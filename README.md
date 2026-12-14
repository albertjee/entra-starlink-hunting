![AEGIS Agent Identity Governance logo](assets/aegis-logo.png)

# entra-starlink-hunting

[![Validate KQL Pack](https://github.com/albertjee/entra-starlink-hunting/actions/workflows/validate.yml/badge.svg)](https://github.com/albertjee/entra-starlink-hunting/actions/workflows/validate.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) [![PowerShell 7+](https://img.shields.io/badge/PowerShell-7%2B-5391FE?logo=powershell&logoColor=white)](tests/Validate-KqlPack.ps1) [![Language: KQL](https://img.shields.io/badge/Language-KQL-blue)](queries) [![Microsoft Sentinel](https://img.shields.io/badge/Microsoft-Sentinel-0078D4?logo=microsoftazure&logoColor=white)](queries/sentinel) [![Defender XDR](https://img.shields.io/badge/Microsoft-Defender%20XDR-0078D4?logo=microsoft&logoColor=white)](queries/defender-xdr) [![Entra ID](https://img.shields.io/badge/Entra%20ID-Conditional%20Access-0078D4)](docs/conditional-access-blueprint.md) [![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1550.001%20%7C%20T1539%20%7C%20T1557-red)](#mitre-attck-coverage)

A KQL hunting and schema-validation pack for Microsoft Sentinel and Microsoft Defender XDR. It helps identity and security teams distinguish routine Starlink (AS14593) gateway changes from possible token replay or adversary-in-the-middle (AiTM) activity. The hunts correlate network, session, device, and alert evidence to support defensible containment decisions.

> **Validate in your tenant before enabling alerts.** Run the `getschema` preflight, then test each hunt against representative sign-ins.

## Quick Start

Start with the platform your SOC uses for sign-in investigations. Detection engineers can validate and save the hunts there. IAM architects can use the [Conditional Access blueprint](docs/conditional-access-blueprint.md) to review policy exceptions while preserving device, authentication, and risk controls.

| Validation | Evidence available |
| --- | --- |
| Sentinel | One Log Analytics workspace passed 38 schema checks and all 42 synthetic checks, including missing prior device ID. Both live hunts and the persistence audit ran and returned zero matches. |
| Defender XDR synthetic | All 69 cases passed in Log Analytics, including High and Critical travel-mapping cases and the shipped correlation query with an empty metadata mapping. |
| Defender XDR live | Native schema, telemetry coverage, and custom detection eligibility await validation in a Defender tenant. Starlink classification requires native ASN data or maintained AS14593 prefixes. |

1. **Run the static checks.** Open PowerShell 7 at the repository root.

   ```powershell
   & .\tests\Validate-KqlPack.ps1
   ```

2. **Validate Sentinel in an existing workspace.** Sign in to the Azure tenant and subscription that own your Log Analytics workspace. Confirm it receives the [required Entra logs](#required-log-tables-and-licensing), then replace the two workspace names below.

   ```powershell
   Connect-AzAccount
   $resourceGroup = 'your-resource-group'
   $workspaceName = 'your-log-analytics-workspace'

   & .\tests\Invoke-SentinelValidation.ps1 `
     -ResourceGroupName $resourceGroup `
     -WorkspaceName $workspaceName
   ```

   Check that all required schema fields report `OK`, all three live queries complete, and the synthetic suite reports 42 `PASS` rows. The live queries can complete with zero matches.

3. **Validate Defender XDR.** If you have Advanced Hunting access, run both XDR preflight blocks before running the three hunts. Check network coverage against known Starlink activity. Follow the [live preflight instructions](#live-getschema-preflight).

   If Defender XDR is unavailable, use the same Log Analytics workspace to run the synthetic XDR suite. Expect 69 `PASS` rows. Live Defender validation still requires a Defender tenant.

   ```powershell
   $context = Get-AzContext
   & .\Setup-EntraLogAnalytics.ps1 `
     -TenantId $context.Tenant.Id `
     -SubscriptionId $context.Subscription.Id `
     -ResourceGroupName $resourceGroup `
     -WorkspaceName $workspaceName `
     -Mode ValidateXdrSamples
   ```

## Executive overview

Starlink can change a sign-in’s apparent location within minutes as traffic moves between gateways. IP geolocation can therefore contribute to Entra ID Protection detections such as `unlikelyTravel` and `mcasImpossibleTravel` during legitimate access.

> **Compare device and session evidence before treating a gateway hop as replay.**

For example, two successful Sentinel sign-ins a few minutes apart can have different AS14593 gateway IPs while retaining the same managed, compliant device and client. With no disqualifying evidence, the hunt can return `LIKELY_BENIGN`. If a similar pair pivots to another ASN on an unmanaged device and an Entra risk event correlates to either sign-in, the hunt can return `HIGH_SUSPICION` with `Escalate = true`. Review the underlying events and follow the [SOC triage playbook](docs/soc-triage-playbook.md) for containment and evidence recording.

| Verdict          | Meaning                                                                                                                                                                                         |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HIGH_SUSPICION` | A network change plus weak device posture, or device or client changes on an unmanaged endpoint. The alert-correlation hunt requires a matching impacted device for immediate escalation.       |
| `LOW_SUSPICION`  | A network change consistent with failover on the same device and OS. Verify the explanation promptly.                                                                                           |
| `LIKELY_BENIGN`  | Consistent device posture across AS14593 hops with no disqualifying evidence. Sentinel checks Entra management and compliance. Defender XDR also checks Defender for Endpoint (MDE) onboarding. |
| `INVESTIGATE`    | Missing telemetry, mixed network evidence, or unexplained device differences warrant further review.                                                                                            |

## Architecture

```mermaid
flowchart LR
    subgraph Preflight
        P1[verify-sentinel-schema.kql] --> P2[getschema: Sentinel tables]
        P3[verify-xdr-schema.kql] --> P4[getschema: XDR tables]
    end
    subgraph Sentinel
        A1[SigninLogs + AADNonInteractiveUserSignInLogs] --> S1[Hop and session pairing]
        A2[AADUserRiskEvents] --> S1
        S1 --> V1[TriageVerdict + Escalate]
    end
    subgraph DefenderXDR
        X1[EntraIdSignInEvents] --> X2[Hop and session pairing]
        X3[DeviceInfo: arg_max dedup] --> X2
        X4[AlertEvidence + AlertInfo] --> X5[Alert correlation by AccountUpn]
        X2 --> V2[TriageVerdict + Escalate]
        X5 --> V2
    end
    V1 --> T[SOC triage playbook]
    V2 --> T
    T --> R[Persistence audit: AuditLogs]
```

```text
Preflight (getschema) -> confirm columns and types in the tenant
  -> pair sign-ins per user or session -> posture + ASN + velocity (evidence)
  -> correlate alerts by account and time -> TriageVerdict
  -> Escalate=true or independently verified replay evidence: contain promptly and audit persistence
  -> Uncorroborated HIGH_SUSPICION: verify promptly; contain if denied or unresolved
  -> LOW_SUSPICION / INVESTIGATE: verify and follow the SOC triage playbook
  -> LIKELY_BENIGN: spot-check, dismiss to tune baseline
```

## Repository map

```text
entra-starlink-hunting/
├── README.md
├── LICENSE
├── queries/
│   ├── preflight/
│   │   ├── verify-sentinel-schema.kql
│   │   └── verify-xdr-schema.kql
│   ├── sentinel/
│   │   ├── starlink-hop-vs-replay.kql
│   │   └── same-session-ip-hop-sentinel.kql
│   ├── defender-xdr/
│   │   ├── starlink-device-posture-hunt.kql
│   │   ├── starlink-alert-correlation.kql
│   │   └── same-session-ip-hop-xdr.kql
│   └── remediation/
│       └── post-hop-persistence-audit.kql
├── docs/
│   ├── conditional-access-blueprint.md
│   └── soc-triage-playbook.md
└── tests/
    └── Validate-KqlPack.ps1
```

## Query reference

| File                                                                                      | Platform     | Purpose                                                                                                                | Required log tables                                                               | Permissions                                       |
| ----------------------------------------------------------------------------------------- | ------------ | ---------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------- |
| [verify-sentinel-schema.kql](queries/preflight/verify-sentinel-schema.kql)                | Sentinel     | `getschema` check for the hunts and persistence audit                                                                  | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents`, `AuditLogs` | Log Analytics Reader                              |
| [verify-xdr-schema.kql](queries/preflight/verify-xdr-schema.kql)                          | Defender XDR | `getschema` check of XDR columns and types, plus a value probe for guarded fields                                      | `EntraIdSignInEvents`, `DeviceInfo`, `AlertInfo`, `AlertEvidence`                 | Advanced Hunting; Security Reader or higher       |
| [starlink-hop-vs-replay.kql](queries/sentinel/starlink-hop-vs-replay.kql)                 | Sentinel     | Pairs Starlink hops per user, scores ASN, device, OS, velocity, and correlated Entra risk                              | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents`              | Log Analytics Reader; Entra ID P2 for risk events |
| [same-session-ip-hop-sentinel.kql](queries/sentinel/same-session-ip-hop-sentinel.kql)     | Sentinel     | Same-session IP change, works without Starlink                                                                         | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents`              | Log Analytics Reader; Entra ID P2 for risk events |
| [starlink-device-posture-hunt.kql](queries/defender-xdr/starlink-device-posture-hunt.kql) | Defender XDR | Starlink sign-ins enriched with device inventory, posture, and alerts near each sign-in | `EntraIdSignInEvents`, `DeviceInfo`, `AlertEvidence` | Advanced Hunting; Security Reader or higher |
| [starlink-alert-correlation.kql](queries/defender-xdr/starlink-alert-correlation.kql)     | Defender XDR | Joins `AlertEvidence` to `AlertInfo` on `AlertId`, correlates by `AccountUpn` with Starlink posture and MDE onboarding | `EntraIdSignInEvents`, `DeviceInfo`, `AlertEvidence`, `AlertInfo`                 | Advanced Hunting; Security Reader or higher       |
| [same-session-ip-hop-xdr.kql](queries/defender-xdr/same-session-ip-hop-xdr.kql)           | Defender XDR | Same-`SessionId` IP change with posture comparison                                                                     | `EntraIdSignInEvents`, `DeviceInfo`, `AlertEvidence`                              | Advanced Hunting; Security Reader or higher       |
| [post-hop-persistence-audit.kql](queries/remediation/post-hop-persistence-audit.kql)      | Sentinel     | Successful persistence operations within 2 hours after a suspicious hop, matched by actor or target                    | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`                      | Log Analytics Reader                              |

Run both preflights before deployment and start with saved hunts. The two Defender XDR sign-in hunts retain the source `Timestamp` and `ReportId` for custom detections. Keep the aggregate alert-correlation query as a saved hunt. Validate the evaluation window and entity mapping before scheduling any detection.

## Live getschema preflight

Run these checks in each target workspace. For Log Analytics, [Setup-EntraLogAnalytics.ps1](Setup-EntraLogAnalytics.ps1) supports `-Mode Preflight` for the schema check and `-Mode ValidateQueries` to run the two Sentinel hunts and persistence audit and report match counts.

1. **Sentinel:** open the workspace's Logs blade and paste `queries/preflight/verify-sentinel-schema.kql`. Run it.
2. **Defender XDR:** open Advanced Hunting and paste `queries/preflight/verify-xdr-schema.kql`. Run block 1 first. Then run block 2 as its own query.
3. Read the `Status` column:
   - `OK` confirms a supported column type.
   - `MISSING` identifies a required field to restore or map before deployment.
   - `OPTIONAL_MISSING` identifies a coverage gap handled by `column_ifexists`. Record the missing signal.
   - `TYPE_MISMATCH` requires review. Confirm that the specific field has a compatible `tostring()`, `todouble()`, or `toint()` conversion before relying on it.
4. In XDR block 2, check `NetworkCoverage`, `UnknownNetworkRows`, and `StarlinkRows` against known traffic. A result of `UNAVAILABLE`, `PARTIAL`, or `NO_DATA` means coverage is missing or incomplete. Check `LatitudeNonNull` and `LongitudeNonNull` before using velocity evidence.

**XDR ASN coverage.** The published [EntraIdSignInEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table) does not list a native ASN column. The hunts use a positive native ASN if available. Otherwise, supply current, complete AS14593 IPv4 and IPv6 route prefixes in the matching `starlinkIPv4Ranges` and `starlinkIPv6Ranges` parameters in each hunt and preflight block 2. An empty list leaves that address family unclassified in the absence of native ASN. A configured list identifies Starlink versus other networks for its family. Exact ASN values and pivots between two other ASNs still require native ASN data. Refresh the prefixes before use and verify the probe against known Starlink sign-ins. Use the Sentinel hunts where native ASN coverage is needed.

Run the setup script with `-Mode ValidateSamples` to test both Sentinel hunts and the persistence audit with synthetic data in your workspace's query engine. It checks verdicts, escalation, risk on either sign-in, duplicate and missing correlation IDs, blocked sign-ins, and successful audit events matched by actor or target.

From the repository root in a signed-in PowerShell 7 session, run all three Sentinel checks with [Invoke-SentinelValidation.ps1](tests/Invoke-SentinelValidation.ps1). It uses the active Azure tenant and subscription. Supply `-TenantId` and `-SubscriptionId` together to pin the target across reruns.

```powershell
& .\tests\Invoke-SentinelValidation.ps1 -ResourceGroupName 'my-resource-group' -WorkspaceName 'my-workspace'
```

The pack includes the generic validator, runner, and synthetic fixtures. Keep validation scripts or configuration with fixed Azure tenant IDs, subscription IDs, or workspace names under `tests/local/`. Git ignores that directory. Build release archives from tracked files so local validation stays out of the pack.

If Defender XDR is unavailable, run `Setup-EntraLogAnalytics.ps1` with `-Mode ValidateXdrSamples` and the same Log Analytics workspace arguments. The [XDR synthetic suite](tests/Validate-XdrSample.ps1) runs all three hunts with fixture tables and checks verdicts, session pairing, ASN and prefix classification, and alert escalation. Live XDR schema, telemetry coverage, and custom detection eligibility still require a Defender tenant.

## Required log tables and licensing

- **Sentinel workspace:** Entra ID diagnostic settings sending `SignInLogs`, `NonInteractiveUserSignInLogs`, `AuditLogs`, and `UserRiskEvents`. `Apply` includes all four categories by default. For workspaces provisioned by an earlier revision, enable any missing category on the existing setting and rerun preflight after ingestion.
- **Entra ID P2:** required for Identity Protection risk events.
- **Defender XDR:** Advanced Hunting, with Microsoft Defender for Endpoint for `DeviceInfo`.
- **Intune:** compliance signals.

## Parameter guide

Each query declares its parameters at the top.

| Parameter                                  | Default                                                | Effect                                                                               |
| ------------------------------------------ | ------------------------------------------------------ | ------------------------------------------------------------------------------------ |
| `lookback`                                 | `14d`                                                  | Time window for sign-ins, device inventory, alerts, and risk events                  |
| `hopWindow`                                | `2h`                                                   | Maximum gap between two sign-ins counted as one hop                                  |
| `starlinkAsn`                              | `"14593"` (Sentinel, string) or `14593` (XDR, integer) | ASN anchor. XDR can use maintained Starlink prefixes when native ASN is unavailable. |
| `velocityThresholdKmH`                     | `900.0`                                                | Elevated velocity flag. Above 1800 km/h shows `Strong`. Evidence only.               |
| `starlinkIPv4Ranges`, `starlinkIPv6Ranges` | `[]` (XDR)                                             | Current AS14593 BGP prefixes for XDR tenants without native ASN data                 |
| `idleGapSeconds`                           | `1800`                                                 | Sentinel same-session fallback key idle gap                                          |
| `correlationWindow`                         | `2h`                                                   | Defender XDR alert evidence window on either side of a sign-in |
| `unlinkedRiskWindow`                        | `2h`                                                   | Sentinel window around either sign-in for risk events with no correlation ID |
| `persistenceWindow`                        | `2h`                                                   | Post-hop persistence audit window                                                    |

> **Velocity alone never escalates a Starlink hop.** LEO gateway hops can look physically impossible.

Tune against your own baseline before alerting.

## Schema and field notes

- **Sentinel:** `AutonomousSystemNumber` is compared as a string. Device fields come from `DeviceDetail`. Location comes from `LocationDetails.geoCoordinates`.
- **Defender XDR:** `EntraIdSignInEvents` uses `EntraIdDeviceId` and integer values for `IsCompliant` and `IsManaged`. `IncidentId` in alert correlation is optional. Use `AlertId` to locate the alert when incident information is unavailable.
- **Incomplete device evidence:** A missing MDE inventory match does not establish that a device is unmanaged. Check Entra management and compliance fields independently and investigate unknown posture.
- **Authentication outcome:** Hunts and persistence hop selection use successful sign-ins. Use the original sign-in logs to investigate blocked or failed attempts. Sentinel checks exact risk correlation for both sign-ins. Missing sign-in correlation IDs or nearby same-user risk events with no correlation ID keep an otherwise low-risk result in `INVESTIGATE`. Nearby unlinked risk cannot trigger escalation on its own.
- **DeviceInfo:** deduplicated with `summarize arg_max(Timestamp, ...) by AadDeviceId` over `lookback`, then left-joined on `EntraIdDeviceId == AadDeviceId`.
- **Latitude, Longitude, UserAgent:** read with `column_ifexists` and guarded with `todouble`, `tostring`, and `isnotnull`. Never assumed numeric.
- **Schema drift:** optional fields use `column_ifexists()`, so a missing column degrades the signal rather than breaking the query.
- **Session key (Sentinel):** `SessionId`, then `CorrelationId`, then a fallback of user, device, user agent, and app with a 30-minute idle gap. `CorrelationId` is usually unique per sign-in event, so the pairing yield from that tier is low.

## Validation and its limits

```powershell
pwsh -NoProfile -File ./tests/Validate-KqlPack.ps1
```

The validator performs **static checks only**:

- Every required file exists and is non-empty.
- No placeholder tokens (`TODO`, `FIXME`, `<tenant>`, `example.com`) in `.kql` files.
- Sentinel queries do not reference XDR-only columns, and XDR queries do not reference Sentinel-only columns. `queries/preflight/*.kql` is excluded on purpose because it inspects both schemas.
- Every relative link in this README resolves.
- The setup and public validation scripts parse as PowerShell.

Treat a passing result as evidence of repository integrity. Use tenant preflight to verify schema compatibility and run each hunt against representative data to validate detection behavior before deployment.

CI also runs [the setup safety checks](tests/Test-EntraSetupSafety.ps1) with mocked Azure calls. They cover write confirmation, zero writes in `Preview` and `Apply -WhatIf`, provider registration failures, and safe retries after a partial setup. `Apply` verifies the workspace destination and enabled log categories after writing. If verification fails, review the reported state before retrying.

### Release gate for detection changes

From a clean checkout of the release candidate, run both synthetic suites using an approved Log Analytics test workspace and an account with query access. The standard pull request checks use no Azure credentials.

```powershell
$candidate = git rev-parse HEAD
Write-Host "Release candidate SHA $candidate"
$target = @{
    TenantId          = '<test-tenant-guid>'
    SubscriptionId    = '<test-subscription-guid>'
    ResourceGroupName = '<test-resource-group>'
    WorkspaceName     = '<test-workspace>'
}
Connect-AzAccount -Tenant $target.TenantId -Subscription $target.SubscriptionId
./Setup-EntraLogAnalytics.ps1 @target -Mode ValidateSamples
./Setup-EntraLogAnalytics.ps1 @target -Mode ValidateXdrSamples
```

Record the candidate SHA, each suite's pass and fail totals, and any errors in the release checklist. Publish only after both suites pass for that SHA. A skipped or incomplete run leaves the gate open. The XDR suite runs synthetic data in Log Analytics. Native Defender XDR validation is tracked separately.

## MITRE ATT&CK coverage

| Technique                          | Coverage                                                      |
| ---------------------------------- | ------------------------------------------------------------- |
| T1550.001 Application Access Token | Hop and session replay detection                              |
| T1539 Steal Web Session Cookie     | Session IP change with posture change, and replay-type alerts |
| T1557 Adversary-in-the-Middle      | ASN shift with unmanaged device, and AiTM-type alerts         |
| T1098 Account Manipulation         | Post-hop persistence audit                                    |
| T1078 Valid Accounts               | Post-hop persistence audit                                    |

## Operational disclaimer

Use these queries as hunting starters. Establish a tenant baseline for sign-ins, device inventory, alerts, and risk events before operational use. A SOC analyst owns the containment decision and records the evidence that supports it. This independent project has no affiliation with Microsoft or Starlink.

## Further reading

- [Conditional Access blueprint](docs/conditional-access-blueprint.md)
- [SOC triage playbook](docs/soc-triage-playbook.md)

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Albert Jee, AEGIS JEE Advisory LLC.

## Author / Maintainer

Albert Jee is the Principal IAM Architect at AEGIS JEE Advisory LLC and brings more than 15 years of enterprise security architecture and identity engineering experience. At Microsoft, he served as a FastTrack Architect and Microsoft Consulting Services consultant and supported global OEM partners in the Windows Server group. He advises CISOs and architecture teams on Zero Trust enforcement, Microsoft Entra ID, non-human identity governance, and security controls for agentic AI.

For architecture reviews or advisory inquiries, [message Albert on LinkedIn](https://www.linkedin.com/in/albertjee/).
