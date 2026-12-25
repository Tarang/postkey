// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISwapGuard} from "../../src/interfaces/ISwapGuard.sol";

/// @notice Malicious ERC-20 token that attempts to re-enter SwapGuard.open/close during `approve` or `transferFrom`.
contract MockReenteringToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    address public targetGuard;
    address public otherToken;
    bool public reenterOnApprove;
    bool public reenterOnTransferFrom;
    bool public callCloseInsteadOfOpen;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function configureAttack(
        address guard_,
        address otherToken_,
        bool onApprove_,
        bool onTransferFrom_,
        bool callClose_
    ) external {
        targetGuard = guard_;
        otherToken = otherToken_;
        reenterOnApprove = onApprove_;
        reenterOnTransferFrom = onTransferFrom_;
        callCloseInsteadOfOpen = callClose_;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        if (reenterOnApprove) {
            reenterOnApprove = false;
            _fireAttack();
        }
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        require(allowance[from][msg.sender] >= amount, "allow");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        if (reenterOnTransferFrom) {
            reenterOnTransferFrom = false;
            _fireAttack();
        }
        return true;
    }

    function _fireAttack() private {
        if (callCloseInsteadOfOpen) {
            ISwapGuard(targetGuard).close(address(this), address(this));
        } else {
            ISwapGuard(targetGuard).open(uint64(block.timestamp + 60), address(this), otherToken, 100, 1);
        }
    }
}
