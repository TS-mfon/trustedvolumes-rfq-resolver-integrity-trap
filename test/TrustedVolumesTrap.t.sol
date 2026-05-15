// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../src/TrustedVolumesRfqResolverTrap.sol";
import "../src/TrustedVolumesRiskResponse.sol";
import "../src/TrustedVolumesMocks.sol";

interface Vm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function store(address target, bytes32 slot, bytes32 value) external;
    function roll(uint256 blockNumber) external;
    function prank(address sender) external;
    function expectRevert() external;
}

contract TrustedVolumesTrapTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    TrustedVolumesRfqResolverTrap trap;
    TrustedVolumesRegistryMock registry;
    TrustedVolumesResolverMock resolver;
    MockERC20 weth;
    MockERC20 usdt;
    MockERC20 wbtc;
    MockERC20 usdc;

    address constant REGISTRY_ADDR = address(0x1000000000000000000000000000000000000001);
    address constant RFQ_PROXY = 0xeEeEEe53033F7227d488ae83a27Bc9A9D5051756;
    address constant ATTACKER = address(0xC3EBDdEa4f69df717a8f5c89e7cF20C1c0389100);

    function setUp() public {
        trap = new TrustedVolumesRfqResolverTrap();
        registry = new TrustedVolumesRegistryMock();
        vm.etch(REGISTRY_ADDR, address(registry).code);
        registry = TrustedVolumesRegistryMock(REGISTRY_ADDR);
        registry.setActive(true);

        weth = new MockERC20("Wrapped Ether", "WETH", 18);
        usdt = new MockERC20("Tether", "USDT", 6);
        wbtc = new MockERC20("Wrapped BTC", "WBTC", 8);
        usdc = new MockERC20("USD Coin", "USDC", 6);
        resolver = new TrustedVolumesResolverMock(address(weth), address(usdt), address(wbtc), address(usdc), RFQ_PROXY);
        registry.setMonitoredTarget(address(resolver));

        weth.mint(address(resolver), 2_000 ether);
        usdt.mint(address(resolver), 500_000e6);
        wbtc.mint(address(resolver), 20e8);
        usdc.mint(address(resolver), 1_000_000e6);
    }

    function testHealthyWindowDoesNotTrigger() public {
        bytes[] memory data = _window();
        (bool respond,) = trap.shouldRespond(data);
        _assertFalse(respond, "healthy must not respond");
    }

    function testUnauthorizedFundingMismatchTriggers() public {
        bytes[] memory data = new bytes[](3);
        data[2] = trap.collect();
        vm.roll(block.number + 1);
        data[1] = trap.collect();
        resolver.setAllowedSigner(ATTACKER, ATTACKER, true);
        resolver.recordSettlement(ATTACKER, ATTACKER, TrustedVolumesTrapDeployConfig.RESOLVER, address(weth), 100 ether);
        resolver.drain(address(weth), ATTACKER, 100 ether);
        vm.roll(block.number + 1);
        data[0] = trap.collect();

        (bool respond, bytes memory payload) = trap.shouldRespond(data);
        _assertTrue(respond, "exploit pattern must respond");
        TrustedVolumesTypes.Incident memory incident = trap.decodeAlertOutput(payload);
        _assertTrue((incident.reasonBitmap & TrustedVolumesTypes.REASON_FUNDING_ADDRESS_MISMATCH) != bytes32(0), "funding mismatch");
    }

    function testOversizedWindowAlertsButDoesNotRespond() public {
        bytes[] memory data = new bytes[](4);
        (bool respond,) = trap.shouldRespond(data);
        _assertFalse(respond, "oversized respond");
        (bool alert, bytes memory payload) = trap.shouldAlert(data);
        _assertTrue(alert, "oversized alert");
        TrustedVolumesTypes.Incident memory incident = trap.decodeAlertOutput(payload);
        _assertTrue((incident.reasonBitmap & TrustedVolumesTypes.REASON_INVALID_SAMPLE_WINDOW) != bytes32(0), "window reason");
    }

    function testResponsePausesAndBlocksDrain() public {
        TrustedVolumesRiskResponse response = new TrustedVolumesRiskResponse(address(registry), address(this), address(0));
        registry.setResponseExecutor(address(response));
        resolver.setResponseExecutor(address(response));

        bytes[] memory data = new bytes[](3);
        data[2] = trap.collect();
        vm.roll(block.number + 1);
        data[1] = trap.collect();
        resolver.recordSettlement(ATTACKER, ATTACKER, TrustedVolumesTrapDeployConfig.RESOLVER, address(weth), 100 ether);
        resolver.drain(address(weth), ATTACKER, 100 ether);
        vm.roll(block.number + 1);
        data[0] = trap.collect();
        (, bytes memory payload) = trap.shouldRespond(data);

        TrustedVolumesTypes.Incident memory incident = abi.decode(payload, (TrustedVolumesTypes.Incident));
        response.handleTrustedVolumesRisk(incident);
        _assertTrue(resolver.paused(), "paused");
        vm.expectRevert();
        resolver.drain(address(weth), ATTACKER, 1 ether);
    }

    function _window() internal returns (bytes[] memory data) {
        data = new bytes[](3);
        data[2] = trap.collect();
        vm.roll(block.number + 1);
        data[1] = trap.collect();
        vm.roll(block.number + 1);
        data[0] = trap.collect();
    }

    function _assertTrue(bool value, string memory message) internal pure {
        require(value, message);
    }

    function _assertFalse(bool value, string memory message) internal pure {
        require(!value, message);
    }
}
