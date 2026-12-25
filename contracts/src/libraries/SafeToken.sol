// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title SafeToken
/// @notice Audited minimal ERC-20 call helpers safely handling Ethereum Mainnet USDT's missing
///         `bool` return value, non-zero-to-non-zero `approve` reverts, and non-reverting `false` returns.
library SafeToken {
    bytes4 private constant APPROVE_SELECTOR = 0x095ea7b3; // approve(address,uint256)
    bytes4 private constant TRANSFER_SELECTOR = 0xa9059cbb; // transfer(address,uint256)
    bytes4 private constant TRANSFER_FROM_SELECTOR = 0x23b872dd; // transferFrom(address,address,uint256)
    bytes4 private constant BALANCE_OF_SELECTOR = 0x70a08231; // balanceOf(address)
    bytes4 private constant ALLOWANCE_SELECTOR = 0xdd62ed3e; // allowance(address,address)

    error TokenNotContract(address token);
    error InvalidSpender(address spender);
    error InvalidRecipient(address recipient);
    error InvalidSender(address sender);
    error ApproveFailed(address token, address spender, uint256 amount);
    error TransferFailed(address token, address to, uint256 amount);
    error TransferFromFailed(address token, address from, address to, uint256 amount);
    error BalanceOfFailed(address token, address account);
    error AllowanceFailed(address token, address owner, address spender);

    /// @notice Safely sets ERC-20 allowance, supporting tokens with missing bool returns (Mainnet USDT)
    ///         and tokens that revert when changing a non-zero allowance to another non-zero value.
    /// @dev Blocks `spender == address(0)`, `spender == token`, and `spender == address(this)`.
    function safeForceApprove(address token, address spender, uint256 amount) internal {
        if (token == address(0) || token.code.length == 0) {
            revert TokenNotContract(token);
        }
        if (spender == address(0) || spender == token || spender == address(this)) {
            revert InvalidSpender(spender);
        }

        if (_tryApprove(token, spender, amount)) {
            return;
        }

        if (amount > 0) {
            // Reset existing non-zero allowance to 0 first (USDT legacy pattern), then approve exact amount.
            if (!_tryApprove(token, spender, 0)) {
                revert ApproveFailed(token, spender, 0);
            }
            if (!_tryApprove(token, spender, amount)) {
                revert ApproveFailed(token, spender, amount);
            }
            return;
        }

        revert ApproveFailed(token, spender, 0);
    }

    /// @notice Safely executes ERC-20 `transfer`, handling empty return data (USDT) and false returns.
    function safeTransfer(address token, address to, uint256 amount) internal {
        if (token == address(0) || token.code.length == 0) {
            revert TokenNotContract(token);
        }
        if (to == address(0)) {
            revert InvalidRecipient(to);
        }
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(TRANSFER_SELECTOR, to, amount));
        if (!_isValidBoolReturn(ok, ret)) {
            revert TransferFailed(token, to, amount);
        }
    }

    /// @notice Safely executes ERC-20 `transferFrom`, handling empty return data (USDT) and false returns.
    function safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        if (token == address(0) || token.code.length == 0) {
            revert TokenNotContract(token);
        }
        if (from == address(0)) {
            revert InvalidSender(from);
        }
        if (to == address(0)) {
            revert InvalidRecipient(to);
        }
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(TRANSFER_FROM_SELECTOR, from, to, amount));
        if (!_isValidBoolReturn(ok, ret)) {
            revert TransferFromFailed(token, from, to, amount);
        }
    }

    /// @notice Safely queries ERC-20 `balanceOf` via `staticcall` (cannot mutate state or re-enter writes).
    function safeBalanceOf(address token, address account) internal view returns (uint256 bal) {
        if (token == address(0) || token.code.length == 0) {
            revert TokenNotContract(token);
        }
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(BALANCE_OF_SELECTOR, account));
        if (!ok || ret.length != 32) {
            revert BalanceOfFailed(token, account);
        }
        bal = abi.decode(ret, (uint256));
    }

    /// @notice Safely queries ERC-20 `allowance` via `staticcall` (cannot mutate state or re-enter writes).
    function safeAllowance(address token, address owner, address spender) internal view returns (uint256 allowed) {
        if (token == address(0) || token.code.length == 0) {
            revert TokenNotContract(token);
        }
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(ALLOWANCE_SELECTOR, owner, spender));
        if (!ok || ret.length != 32) {
            revert AllowanceFailed(token, owner, spender);
        }
        allowed = abi.decode(ret, (uint256));
    }

    function _tryApprove(address token, address spender, uint256 amount) private returns (bool) {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(APPROVE_SELECTOR, spender, amount));
        return _isValidBoolReturn(ok, ret);
    }

    function _isValidBoolReturn(bool ok, bytes memory ret) private pure returns (bool) {
        if (!ok) return false;
        if (ret.length == 0) return true; // Mainnet USDT omits bool return
        if (ret.length == 32) {
            uint256 word;
            assembly {
                word := mload(add(ret, 32))
            }
            return word == 1;
        }
        return false;
    }
}
