// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Standard ERC-20 mock returning `bool(true)` on state-changing calls.
contract MockERC20 {
    string public name;
    string public symbol;
    uint8 public immutable decimals;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(string memory name_, string memory symbol_, uint8 decimals_) {
        name = name_;
        symbol = symbol_;
        decimals = decimals_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) public virtual returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) public virtual returns (bool) {
        require(balanceOf[msg.sender] >= amount, "ERC20: insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) public virtual returns (bool) {
        require(balanceOf[from] >= amount, "ERC20: insufficient balance");
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "ERC20: insufficient allowance");
        allowance[from][msg.sender] = allowed - amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @notice Fee-on-transfer ERC-20 mock taking `feeBps` (out of 10_000) burned on every transfer.
contract MockFeeOnTransferERC20 is MockERC20 {
    uint256 public immutable feeBps;

    constructor(string memory name_, string memory symbol_, uint8 decimals_, uint256 feeBps_)
        MockERC20(name_, symbol_, decimals_)
    {
        require(feeBps_ < 10_000, "fee too high");
        feeBps = feeBps_;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        require(balanceOf[msg.sender] >= amount, "FOT: insufficient balance");
        uint256 fee = (amount * feeBps) / 10_000;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += (amount - fee);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        require(balanceOf[from] >= amount, "FOT: insufficient balance");
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "FOT: insufficient allowance");
        allowance[from][msg.sender] = allowed - amount;
        uint256 fee = (amount * feeBps) / 10_000;
        balanceOf[from] -= amount;
        balanceOf[to] += (amount - fee);
        return true;
    }
}

/// @notice Adversarial ERC-20 mock that returns `false` WITHOUT reverting when configured.
contract MockReturnFalseERC20 is MockERC20 {
    bool public failApproveNonZero;
    bool public failApproveZero;
    bool public failTransfer;

    constructor() MockERC20("FalseToken", "FLS", 6) {}

    function setFailModes(bool approveNonZero_, bool approveZero_, bool transfer_) external {
        failApproveNonZero = approveNonZero_;
        failApproveZero = approveZero_;
        failTransfer = transfer_;
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        if (amount > 0 && failApproveNonZero) return false;
        if (amount == 0 && failApproveZero) return false;
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        if (failTransfer) return false;
        return super.transfer(to, amount);
    }
}
