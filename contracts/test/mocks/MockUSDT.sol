// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Authentic Ethereum Mainnet USDT (`0xdAC17F958D2ee523a2206206994597C13D831ec7`) mock:
///         1. `approve`, `transfer`, and `transferFrom` return NO `bool` (empty 0-byte returndata).
///         2. `approve(spender, value)` REVERTS if `value != 0 && allowance[msg.sender][spender] != 0`.
contract MockUSDT {
    string public constant name = "Tether USD";
    string public constant symbol = "USDT";
    uint8 public constant decimals = 6;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    /// @dev Reverts on non-zero -> non-zero allowance change, and intentionally returns nothing.
    function approve(address spender, uint256 value) external {
        require(
            !(value != 0 && allowance[msg.sender][spender] != 0),
            "USDT: reset allowance to 0 first"
        );
        allowance[msg.sender][spender] = value;
    }

    /// @dev Intentionally returns nothing (0 bytes).
    function transfer(address to, uint256 value) external {
        require(balanceOf[msg.sender] >= value, "USDT: insufficient balance");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
    }

    /// @dev Intentionally returns nothing (0 bytes).
    function transferFrom(address from, address to, uint256 value) external {
        require(balanceOf[from] >= value, "USDT: insufficient balance");
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= value, "USDT: insufficient allowance");
        allowance[from][msg.sender] = allowed - value;
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }
}
