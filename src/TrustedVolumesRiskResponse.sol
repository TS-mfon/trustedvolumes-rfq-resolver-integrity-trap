// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./TrustedVolumesTypes.sol";

interface ITrustedVolumesEmergency {
    function emergencyPause() external;
    function paused() external view returns (bool);
}

interface ITrustedVolumesAlertSink {
    function notifyTrustedVolumesIncident(TrustedVolumesTypes.Incident calldata incident) external;
}

interface ITrustedVolumesResponseRegistry {
    function environmentId() external view returns (bytes32);
    function monitoredTarget() external view returns (address);
    function responseExecutor() external view returns (address);
    function active() external view returns (bool);
}

contract TrustedVolumesRiskResponse {
    error NotDrosera();
    error WrongInvariant();
    error WrongEnvironment();
    error WrongTarget();
    error WrongResponseExecutor();
    error RegistryInactive();
    error NonActionableIncident();
    error TargetHasNoCode();
    error DuplicateIncident();
    error PauseFailed(bytes returnData);
    error PauseDidNotTakeEffect();

    ITrustedVolumesResponseRegistry public immutable REGISTRY;
    address public immutable DROSERA_CALLER;
    ITrustedVolumesAlertSink public immutable ALERT_SINK;
    mapping(bytes32 => bool) public handledIncident;

    event PauseAttempted(address indexed target, bool success, bytes returnData);
    event IncidentHandled(bytes32 indexed incidentHash, address indexed target, bytes32 reasons);
    event AlertSinkFailed(bytes32 indexed incidentHash);

    constructor(address registry_, address droseraCaller_, address alertSink_) {
        require(registry_ != address(0), "zero registry");
        require(droseraCaller_ != address(0), "zero drosera");
        REGISTRY = ITrustedVolumesResponseRegistry(registry_);
        DROSERA_CALLER = droseraCaller_;
        ALERT_SINK = ITrustedVolumesAlertSink(alertSink_);
    }

    modifier onlyDrosera() {
        if (msg.sender != DROSERA_CALLER) revert NotDrosera();
        _;
    }

    function handleTrustedVolumesRisk(TrustedVolumesTypes.Incident calldata incident) external onlyDrosera {
        bytes32 incidentHash = keccak256(abi.encode(incident));
        if (handledIncident[incidentHash]) revert DuplicateIncident();
        handledIncident[incidentHash] = true;

        if (incident.invariantId != TrustedVolumesTypes.INVARIANT_ID) revert WrongInvariant();
        if (!REGISTRY.active()) revert RegistryInactive();
        if (incident.environmentId != REGISTRY.environmentId()) revert WrongEnvironment();
        if (incident.target != REGISTRY.monitoredTarget()) revert WrongTarget();
        if (REGISTRY.responseExecutor() != address(this)) revert WrongResponseExecutor();
        if ((incident.reasonBitmap & _responseReasons()) == bytes32(0)) revert NonActionableIncident();
        if (incident.target.code.length == 0) revert TargetHasNoCode();

        (bool success, bytes memory returnData) = incident.target.call(
            abi.encodeCall(ITrustedVolumesEmergency.emergencyPause, ())
        );
        emit PauseAttempted(incident.target, success, returnData);
        if (!success) revert PauseFailed(returnData);
        if (!ITrustedVolumesEmergency(incident.target).paused()) revert PauseDidNotTakeEffect();

        if (address(ALERT_SINK) != address(0)) {
            try ALERT_SINK.notifyTrustedVolumesIncident(incident) {}
            catch {
                emit AlertSinkFailed(incidentHash);
            }
        }

        emit IncidentHandled(incidentHash, incident.target, incident.reasonBitmap);
    }

    function _responseReasons() internal pure returns (bytes32) {
        return TrustedVolumesTypes.REASON_UNAUTHORIZED_SIGNER
            | TrustedVolumesTypes.REASON_FUNDING_ADDRESS_MISMATCH
            | TrustedVolumesTypes.REASON_RESOLVER_DRAIN
            | TrustedVolumesTypes.REASON_ALLOWANCE_EXPOSURE;
    }
}
