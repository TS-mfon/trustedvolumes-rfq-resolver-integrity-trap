# TrustedVolumes RFQ Resolver Integrity Trap

This Drosera trap monitors the TrustedVolumes RFQ resolver exploit class observed in May 2026.

## Threat Model

TrustedVolumes was drained through a custom RFQ swap proxy at `0xeEeEEe53033F7227d488ae83a27Bc9A9D5051756`. Public analysis describes an authorization design flaw: an attacker could create a maker/signer relationship they controlled, while the RFQ execution path sourced funds from a different address, the TrustedVolumes resolver `0x9bA0CF1588E1DFA905eC948F7FE5104dD40EDa31`, which had approved the proxy.

The historical transaction is:

`0xc5c61b3ac39d854773b9dc34bd0cdbc8b5bbf75f18551802a0b5881fcb990513`

Sources:

- Halborn: https://www.halborn.com/blog/post/explained-the-trustedvolumes-hack-may-2026
- PurpleOps: https://purple-ops.io/blog/supply-chain-risk-monitoring-may-11

## Invariant

An RFQ settlement must not debit the TrustedVolumes resolver unless the resolver authorized the signer/funding relationship. The trap combines:

- unauthorized signer evidence
- maker/funding-address mismatch
- resolver token balance drain
- resolver allowance exposure to the RFQ proxy

The response only fires for critical reasons. Operational issues such as invalid sample windows, inactive registry, failed metrics reads, or already paused targets are alert-only.

## Response

`TrustedVolumesRiskResponse.handleTrustedVolumesRisk(...)` validates the invariant, environment, target, response executor, Drosera caller, and reason bitmap. It then calls `emergencyPause()` on the protected resolver/adapter. Alert sink failure cannot block containment.

## Deployment

1. Deploy a registry exposing `active()`, `environmentId()`, `monitoredTarget()`, and `responseExecutor()`.
2. Deploy a resolver metrics adapter or protected resolver exposing `trustedVolumesMetrics()`.
3. Generate `TrustedVolumesTrapDeployConfig.sol` with the deployed registry address.
4. Deploy `TrustedVolumesRiskResponse(registry, droseraCaller, alertSink)`.
5. Set registry `responseExecutor` to the response contract.
6. Build with `forge build`.
7. Copy `drosera.toml.example` to `drosera.toml` and fill `response_contract`.
8. Run `drosera dryrun`.
9. Run `drosera apply`.

## Limits

This trap does not prevent a fully atomic exploit that drains funds before Drosera can respond. It is designed to contain progressive or repeated resolver-drain behavior when the protected system exposes a working emergency pause.
