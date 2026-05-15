// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./TrustedVolumesTypes.sol";

contract MockERC20 {
    string public name;
    string public symbol;
    uint8 public immutable decimals;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(string memory name_, string memory symbol_, uint8 decimals_) {
        name = name_;
        symbol = symbol_;
        decimals = decimals_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract TrustedVolumesRegistryMock {
    bool public active = true;
    bytes32 public environmentId = keccak256("MOCK_TRUSTEDVOLUMES_MAINNET");
    address public monitoredTarget;
    address public responseExecutor;

    function setActive(bool value) external {
        active = value;
    }

    function setMonitoredTarget(address value) external {
        monitoredTarget = value;
    }

    function setResponseExecutor(address value) external {
        responseExecutor = value;
    }
}

contract TrustedVolumesResolverMock {
    MockERC20 public immutable weth;
    MockERC20 public immutable usdt;
    MockERC20 public immutable wbtc;
    MockERC20 public immutable usdc;
    address public immutable rfqProxy;
    address public responseExecutor;
    bool public paused;

    TrustedVolumesTypes.Metrics internal metrics;
    mapping(address => mapping(address => bool)) public allowedSigner;

    error Paused();
    error OnlyResponse();

    constructor(address weth_, address usdt_, address wbtc_, address usdc_, address rfqProxy_) {
        weth = MockERC20(weth_);
        usdt = MockERC20(usdt_);
        wbtc = MockERC20(wbtc_);
        usdc = MockERC20(usdc_);
        rfqProxy = rfqProxy_;
    }

    function setResponseExecutor(address executor) external {
        responseExecutor = executor;
    }

    function approveProxy() external {
        weth.approve(rfqProxy, type(uint256).max);
        usdt.approve(rfqProxy, type(uint256).max);
        wbtc.approve(rfqProxy, type(uint256).max);
        usdc.approve(rfqProxy, type(uint256).max);
    }

    function setAllowedSigner(address maker, address signer, bool allowed) external {
        allowedSigner[maker][signer] = allowed;
    }

    function recordSettlement(address maker, address signer, address funding, address token, uint256 amount) external {
        if (paused) revert Paused();
        metrics.lastMaker = maker;
        metrics.lastSigner = signer;
        metrics.lastFundingAddress = funding;
        metrics.lastToken = token;
        metrics.lastAmount = amount;
        metrics.lastSignerAllowedForMaker = allowedSigner[maker][signer];
        metrics.resolverAuthorizedSigner = allowedSigner[address(this)][signer];
    }

    function drain(address token, address to, uint256 amount) external {
        if (paused) revert Paused();
        MockERC20(token).transfer(to, amount);
    }

    function emergencyPause() external {
        if (msg.sender != responseExecutor) revert OnlyResponse();
        paused = true;
    }

    function trustedVolumesMetrics() external view returns (TrustedVolumesTypes.Metrics memory out) {
        out = metrics;
        out.wethBalance = weth.balanceOf(address(this));
        out.usdtBalance = usdt.balanceOf(address(this));
        out.wbtcBalance = wbtc.balanceOf(address(this));
        out.usdcBalance = usdc.balanceOf(address(this));
        out.wethAllowance = weth.allowance(address(this), rfqProxy);
        out.usdtAllowance = usdt.allowance(address(this), rfqProxy);
        out.wbtcAllowance = wbtc.allowance(address(this), rfqProxy);
        out.usdcAllowance = usdc.allowance(address(this), rfqProxy);
        out.paused = paused;
    }
}
