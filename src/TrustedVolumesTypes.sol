// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library TrustedVolumesTypes {
    bytes32 internal constant INVARIANT_ID = keccak256("TRUSTEDVOLUMES_RFQ_RESOLVER_INTEGRITY_V1");

    uint8 internal constant STATUS_OK = 1;
    uint8 internal constant STATUS_REGISTRY_INACTIVE = 2;
    uint8 internal constant STATUS_TARGET_MISSING = 3;
    uint8 internal constant STATUS_METRICS_CALL_FAILED = 4;
    uint8 internal constant STATUS_INVALID_METRICS = 5;
    uint8 internal constant STATUS_ALREADY_PAUSED = 6;

    uint8 internal constant SEVERITY_WARNING = 1;
    uint8 internal constant SEVERITY_HIGH = 2;
    uint8 internal constant SEVERITY_CRITICAL = 3;

    bytes32 internal constant REASON_INVALID_SAMPLE_WINDOW = bytes32(uint256(1 << 0));
    bytes32 internal constant REASON_REGISTRY_INACTIVE = bytes32(uint256(1 << 1));
    bytes32 internal constant REASON_TARGET_MISSING = bytes32(uint256(1 << 2));
    bytes32 internal constant REASON_METRICS_FAILED = bytes32(uint256(1 << 3));
    bytes32 internal constant REASON_INVALID_METRICS = bytes32(uint256(1 << 4));
    bytes32 internal constant REASON_ALREADY_PAUSED = bytes32(uint256(1 << 5));
    bytes32 internal constant REASON_UNAUTHORIZED_SIGNER = bytes32(uint256(1 << 6));
    bytes32 internal constant REASON_FUNDING_ADDRESS_MISMATCH = bytes32(uint256(1 << 7));
    bytes32 internal constant REASON_RESOLVER_DRAIN = bytes32(uint256(1 << 8));
    bytes32 internal constant REASON_ALLOWANCE_EXPOSURE = bytes32(uint256(1 << 9));

    struct Metrics {
        uint256 wethBalance;
        uint256 usdtBalance;
        uint256 wbtcBalance;
        uint256 usdcBalance;
        uint256 wethAllowance;
        uint256 usdtAllowance;
        uint256 wbtcAllowance;
        uint256 usdcAllowance;
        address lastMaker;
        address lastSigner;
        address lastFundingAddress;
        address lastToken;
        uint256 lastAmount;
        bool lastSignerAllowedForMaker;
        bool resolverAuthorizedSigner;
        bool paused;
    }

    struct CollectOutput {
        uint8 schemaVersion;
        uint8 status;
        bytes32 invariantId;
        bytes32 environmentId;
        address registry;
        address target;
        uint256 observedBlockNumber;
        Metrics metrics;
    }

    struct Incident {
        bytes32 invariantId;
        bytes32 environmentId;
        address target;
        uint256 blockNumber;
        bytes32 reasonBitmap;
        uint8 severity;
        Metrics metrics;
        bytes extraData;
    }
}
