// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./ITrap.sol";
import "./TrustedVolumesTrapDeployConfig.sol";
import "./TrustedVolumesTypes.sol";

interface ITrustedVolumesRegistry {
    function active() external view returns (bool);
    function environmentId() external view returns (bytes32);
    function monitoredTarget() external view returns (address);
}

interface ITrustedVolumesMetrics {
    function trustedVolumesMetrics() external view returns (TrustedVolumesTypes.Metrics memory);
}

contract TrustedVolumesRfqResolverTrap is ITrap {
    uint8 public constant SCHEMA_VERSION = 1;
    uint256 public constant REQUIRED_SAMPLES = 3;
    uint256 public constant MAX_BLOCK_GAP = 25;
    uint256 public constant COLLECT_OUTPUT_ENCODED_SIZE = 23 * 32;
    uint256 public constant MIN_DRAIN_VALUE = 1e6;
    uint256 public constant DRAIN_BPS = 2_000;

    bytes32 public constant RESPONSE_REASONS =
        TrustedVolumesTypes.REASON_UNAUTHORIZED_SIGNER |
        TrustedVolumesTypes.REASON_FUNDING_ADDRESS_MISMATCH |
        TrustedVolumesTypes.REASON_RESOLVER_DRAIN |
        TrustedVolumesTypes.REASON_ALLOWANCE_EXPOSURE;

    function collect() external view returns (bytes memory) {
        address registry = TrustedVolumesTrapDeployConfig.REGISTRY;
        TrustedVolumesTypes.CollectOutput memory out;
        out.schemaVersion = SCHEMA_VERSION;
        out.invariantId = TrustedVolumesTypes.INVARIANT_ID;
        out.registry = registry;
        out.observedBlockNumber = block.number;

        bool active;
        try ITrustedVolumesRegistry(registry).active() returns (bool value) {
            active = value;
        } catch {
            out.status = TrustedVolumesTypes.STATUS_METRICS_CALL_FAILED;
            return abi.encode(out);
        }

        if (!active) {
            out.status = TrustedVolumesTypes.STATUS_REGISTRY_INACTIVE;
            return abi.encode(out);
        }

        try ITrustedVolumesRegistry(registry).environmentId() returns (bytes32 environmentId) {
            out.environmentId = environmentId;
        } catch {
            out.status = TrustedVolumesTypes.STATUS_METRICS_CALL_FAILED;
            return abi.encode(out);
        }

        try ITrustedVolumesRegistry(registry).monitoredTarget() returns (address target) {
            out.target = target;
        } catch {
            out.status = TrustedVolumesTypes.STATUS_METRICS_CALL_FAILED;
            return abi.encode(out);
        }

        if (out.target == address(0)) {
            out.status = TrustedVolumesTypes.STATUS_TARGET_MISSING;
            return abi.encode(out);
        }

        try ITrustedVolumesMetrics(out.target).trustedVolumesMetrics() returns (TrustedVolumesTypes.Metrics memory metrics) {
            out.metrics = metrics;
            out.status = metrics.paused ? TrustedVolumesTypes.STATUS_ALREADY_PAUSED : TrustedVolumesTypes.STATUS_OK;
        } catch {
            out.status = TrustedVolumesTypes.STATUS_METRICS_CALL_FAILED;
        }

        return abi.encode(out);
    }

    function shouldRespond(bytes[] calldata data) external pure returns (bool, bytes memory) {
        if (data.length != REQUIRED_SAMPLES) return (false, bytes(""));

        (bool currentOk, TrustedVolumesTypes.CollectOutput memory current) = _decode(data[0]);
        (bool previousOk, TrustedVolumesTypes.CollectOutput memory previous) = _decode(data[1]);
        (bool oldestOk, TrustedVolumesTypes.CollectOutput memory oldest) = _decode(data[REQUIRED_SAMPLES - 1]);
        if (!currentOk || !previousOk || !oldestOk) return (false, bytes(""));
        if (!_validWindow(data)) return (false, bytes(""));
        if (current.schemaVersion != SCHEMA_VERSION || current.invariantId != TrustedVolumesTypes.INVARIANT_ID) {
            return (false, bytes(""));
        }
        if (current.status != TrustedVolumesTypes.STATUS_OK || current.metrics.paused) return (false, bytes(""));

        bytes32 reasons = _criticalReasons(current, previous, oldest);
        if ((reasons & RESPONSE_REASONS) == bytes32(0)) return (false, bytes(""));
        return _incident(TrustedVolumesTypes.SEVERITY_CRITICAL, reasons, current);
    }

    function shouldAlert(bytes[] calldata data) external pure returns (bool, bytes memory) {
        if (data.length != REQUIRED_SAMPLES) {
            return _syntheticAlert(TrustedVolumesTypes.REASON_INVALID_SAMPLE_WINDOW, TrustedVolumesTypes.STATUS_INVALID_METRICS);
        }

        (bool currentOk, TrustedVolumesTypes.CollectOutput memory current) = _decode(data[0]);
        if (!currentOk) return _syntheticAlert(TrustedVolumesTypes.REASON_INVALID_METRICS, TrustedVolumesTypes.STATUS_INVALID_METRICS);

        bytes32 reasons;
        if (!_validWindow(data)) reasons |= TrustedVolumesTypes.REASON_INVALID_SAMPLE_WINDOW;
        if (current.schemaVersion != SCHEMA_VERSION || current.invariantId != TrustedVolumesTypes.INVARIANT_ID) {
            reasons |= TrustedVolumesTypes.REASON_INVALID_METRICS;
        }
        if (current.status == TrustedVolumesTypes.STATUS_REGISTRY_INACTIVE) reasons |= TrustedVolumesTypes.REASON_REGISTRY_INACTIVE;
        if (current.status == TrustedVolumesTypes.STATUS_TARGET_MISSING) reasons |= TrustedVolumesTypes.REASON_TARGET_MISSING;
        if (current.status == TrustedVolumesTypes.STATUS_METRICS_CALL_FAILED) reasons |= TrustedVolumesTypes.REASON_METRICS_FAILED;
        if (current.status == TrustedVolumesTypes.STATUS_INVALID_METRICS) reasons |= TrustedVolumesTypes.REASON_INVALID_METRICS;
        if (current.status == TrustedVolumesTypes.STATUS_ALREADY_PAUSED || current.metrics.paused) reasons |= TrustedVolumesTypes.REASON_ALREADY_PAUSED;
        if (reasons == bytes32(0)) return (false, bytes(""));
        return _incident(TrustedVolumesTypes.SEVERITY_WARNING, reasons, current);
    }

    function decodeAlertOutput(bytes calldata data) external pure returns (TrustedVolumesTypes.Incident memory) {
        return abi.decode(data, (TrustedVolumesTypes.Incident));
    }

    function _criticalReasons(
        TrustedVolumesTypes.CollectOutput memory current,
        TrustedVolumesTypes.CollectOutput memory previous,
        TrustedVolumesTypes.CollectOutput memory oldest
    ) internal pure returns (bytes32 reasons) {
        TrustedVolumesTypes.Metrics memory m = current.metrics;
        if (m.lastAmount > 0 && !m.resolverAuthorizedSigner) {
            reasons |= TrustedVolumesTypes.REASON_UNAUTHORIZED_SIGNER;
        }
        if (m.lastAmount > 0 && m.lastFundingAddress == TrustedVolumesTrapDeployConfig.RESOLVER && m.lastMaker != m.lastFundingAddress) {
            reasons |= TrustedVolumesTypes.REASON_FUNDING_ADDRESS_MISMATCH;
        }
        if (_aggregate(current.metrics) + MIN_DRAIN_VALUE < _aggregate(oldest.metrics)) {
            uint256 drop = _aggregate(oldest.metrics) - _aggregate(current.metrics);
            if ((drop * 10_000) / _max(_aggregate(oldest.metrics), 1) >= DRAIN_BPS) {
                reasons |= TrustedVolumesTypes.REASON_RESOLVER_DRAIN;
            }
        }
        if (
            m.lastAmount > 0 &&
            m.lastFundingAddress == TrustedVolumesTrapDeployConfig.RESOLVER &&
            (previous.metrics.wethAllowance > 0 || previous.metrics.usdtAllowance > 0 || previous.metrics.wbtcAllowance > 0 || previous.metrics.usdcAllowance > 0)
        ) {
            reasons |= TrustedVolumesTypes.REASON_ALLOWANCE_EXPOSURE;
        }
    }

    function _aggregate(TrustedVolumesTypes.Metrics memory m) internal pure returns (uint256) {
        return m.wethBalance + m.usdtBalance + m.wbtcBalance + m.usdcBalance;
    }

    function _validWindow(bytes[] calldata data) internal pure returns (bool) {
        (bool okPrevious, TrustedVolumesTypes.CollectOutput memory previous) = _decode(data[0]);
        if (!okPrevious) return false;
        for (uint256 i = 1; i < data.length; i++) {
            (bool okSample, TrustedVolumesTypes.CollectOutput memory sample) = _decode(data[i]);
            if (!okSample) return false;
            if (sample.schemaVersion != SCHEMA_VERSION) return false;
            if (sample.environmentId != previous.environmentId) return false;
            if (sample.target != previous.target) return false;
            if (previous.observedBlockNumber <= sample.observedBlockNumber) return false;
            if (previous.observedBlockNumber - sample.observedBlockNumber > MAX_BLOCK_GAP) return false;
            previous = sample;
        }
        return true;
    }

    function _decode(bytes calldata raw) internal pure returns (bool, TrustedVolumesTypes.CollectOutput memory out) {
        if (raw.length != COLLECT_OUTPUT_ENCODED_SIZE) return (false, out);
        out.schemaVersion = uint8(_uintAt(raw, 0));
        out.status = uint8(_uintAt(raw, 1));
        out.invariantId = _wordAt(raw, 2);
        out.environmentId = _wordAt(raw, 3);
        out.registry = _addressAt(raw, 4);
        out.target = _addressAt(raw, 5);
        out.observedBlockNumber = _uintAt(raw, 6);
        out.metrics.wethBalance = _uintAt(raw, 7);
        out.metrics.usdtBalance = _uintAt(raw, 8);
        out.metrics.wbtcBalance = _uintAt(raw, 9);
        out.metrics.usdcBalance = _uintAt(raw, 10);
        out.metrics.wethAllowance = _uintAt(raw, 11);
        out.metrics.usdtAllowance = _uintAt(raw, 12);
        out.metrics.wbtcAllowance = _uintAt(raw, 13);
        out.metrics.usdcAllowance = _uintAt(raw, 14);
        out.metrics.lastMaker = _addressAt(raw, 15);
        out.metrics.lastSigner = _addressAt(raw, 16);
        out.metrics.lastFundingAddress = _addressAt(raw, 17);
        out.metrics.lastToken = _addressAt(raw, 18);
        out.metrics.lastAmount = _uintAt(raw, 19);
        out.metrics.lastSignerAllowedForMaker = _uintAt(raw, 20) != 0;
        out.metrics.resolverAuthorizedSigner = _uintAt(raw, 21) != 0;
        out.metrics.paused = _uintAt(raw, 22) != 0;
        return (true, out);
    }

    function _wordAt(bytes calldata raw, uint256 index) internal pure returns (bytes32 word) {
        assembly {
            word := calldataload(add(raw.offset, mul(index, 32)))
        }
    }

    function _uintAt(bytes calldata raw, uint256 index) internal pure returns (uint256) {
        return uint256(_wordAt(raw, index));
    }

    function _addressAt(bytes calldata raw, uint256 index) internal pure returns (address) {
        return address(uint160(uint256(_wordAt(raw, index))));
    }

    function _incident(uint8 severity, bytes32 reasons, TrustedVolumesTypes.CollectOutput memory current)
        internal
        pure
        returns (bool, bytes memory)
    {
        return (
            true,
            abi.encode(
                TrustedVolumesTypes.Incident({
                    invariantId: TrustedVolumesTypes.INVARIANT_ID,
                    environmentId: current.environmentId,
                    target: current.target,
                    blockNumber: current.observedBlockNumber,
                    reasonBitmap: reasons,
                    severity: severity,
                    metrics: current.metrics,
                    extraData: bytes("")
                })
            )
        );
    }

    function _syntheticAlert(bytes32 reasons, uint8 status) internal pure returns (bool, bytes memory) {
        TrustedVolumesTypes.Metrics memory empty;
        return (
            true,
            abi.encode(
                TrustedVolumesTypes.Incident({
                    invariantId: TrustedVolumesTypes.INVARIANT_ID,
                    environmentId: bytes32(0),
                    target: address(0),
                    blockNumber: 0,
                    reasonBitmap: reasons,
                    severity: TrustedVolumesTypes.SEVERITY_WARNING,
                    metrics: empty,
                    extraData: abi.encode(status)
                })
            )
        );
    }

    function _max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
