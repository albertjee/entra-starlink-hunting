# entra-starlink-hunting

[![Validate KQL Pack](https://github.com/albertjee/entra-starlink-hunting/actions/workflows/validate.yml/badge.svg)](https://github.com/albertjee/entra-starlink-hunting/actions/workflows/validate.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PowerShell 7+](https://img.shields.io/badge/PowerShell-7%2B-5391FE?logo=powershell&logoColor=white)](tests/Validate-KqlPack.ps1)
[![Language: KQL](https://img.shields.io/badge/Language-KQL-blue)](queries)
[![Microsoft Sentinel](https://img.shields.io/badge/Microsoft-Sentinel-0078D4?logo=microsoftazure&logoColor=white)](queries/sentinel)
[![Defender XDR](https://img.shields.io/badge/Microsoft-Defender%20XDR-0078D4?logo=microsoft&logoColor=white)](queries/defender-xdr)
[![Entra ID](https://img.shields.io/badge/Entra%20ID-Conditional%20Access-0078D4)](docs/conditional-access-blueprint.md)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1550.001%20%7C%20T1539%20%7C%20T1557-red)](#mitre-attck-coverage)

A device-posture-first KQL detection, schema-verification, and hunting pack for Microsoft Sentinel and Microsoft Defender XDR. It separates benign Starlink (AS14593) gateway hops from session hijacking such as Adversary-in-the-Middle (AiTM) and token replay, and correlates sign-in posture with Defender XDR alerts.

> **Hunting starters, not production rules.** Every query needs a `getschema` preflight and a test run in your tenant before you use it for alerting or response. Static checks in this repo do not prove the queries run.

## Executive overview

Starlink routes user egress across ground gateways within minutes. IP-based geolocation can interpret this as travel and contribute to Entra ID Protection detections such as `unlikelyTravel` and `mcasImpossibleTravel`.

This pack takes the opposite approach. Each sign-in pair is classified by **device posture** (compliance, management, MDE onboarding, OS, browser), not by location. Every primary hunting and alert-correlation query outputs a deterministic `TriageVerdict`:

| Verdict | Meaning |
|---|---|
| `HIGH_SUSPICION` | ASN shift paired with a blank, unmanaged, or non-onboarded device, or OS or user-agent divergence on an unmanaged endpoint. The alert-correlation hunt additionally requires a match to an impacted device for immediate escalation. |
| `LOW_SUSPICION` | Same device and OS across dual-ISP or cellular failover. Quick verification. |
| `LIKELY_BENIGN` | Pure AS14593 gateway hops with consistent posture and no correlated risk events or alerts. Sentinel verifies Entra management and compliance. Defender XDR also checks MDE onboarding. |
| `INVESTIGATE` | Mixed network, partial telemetry, or multi-device anomalies that match none of the above. |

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
  -> HIGH: contain, revoke, audit persistence
  -> LOW / INVESTIGATE: verify, escalate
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

| File | Platform | Purpose | Required log tables | Permissions |
|---|---|---|---|---|
| [verify-sentinel-schema.kql](queries/preflight/verify-sentinel-schema.kql) | Sentinel | `getschema` check for the hunts and persistence audit | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents`, `AuditLogs` | Log Analytics Reader |
| [verify-xdr-schema.kql](queries/preflight/verify-xdr-schema.kql) | Defender XDR | `getschema` check of XDR columns and types, plus a value probe for guarded fields | `EntraIdSignInEvents`, `DeviceInfo`, `AlertInfo`, `AlertEvidence` | Advanced Hunting; Security Reader or higher |
| [starlink-hop-vs-replay.kql](queries/sentinel/starlink-hop-vs-replay.kql) | Sentinel | Pairs Starlink hops per user, scores ASN, device, OS, velocity, and correlated Entra risk | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents` | Log Analytics Reader; Entra ID P2 for risk events |
| [same-session-ip-hop-sentinel.kql](queries/sentinel/same-session-ip-hop-sentinel.kql) | Sentinel | Same-session IP change, works without Starlink | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents` | Log Analytics Reader; Entra ID P2 for risk events |
| [starlink-device-posture-hunt.kql](queries/defender-xdr/starlink-device-posture-hunt.kql) | Defender XDR | Starlink sign-ins enriched with device inventory and posture, with per-account alert counts | `EntraIdSignInEvents`, `DeviceInfo`, `AlertEvidence` | Advanced Hunting; Security Reader or higher |
| [starlink-alert-correlation.kql](queries/defender-xdr/starlink-alert-correlation.kql) | Defender XDR | Joins `AlertEvidence` to `AlertInfo` on `AlertId`, correlates by `AccountUpn` with Starlink posture and MDE onboarding | `EntraIdSignInEvents`, `DeviceInfo`, `AlertEvidence`, `AlertInfo` | Advanced Hunting; Security Reader or higher |
| [same-session-ip-hop-xdr.kql](queries/defender-xdr/same-session-ip-hop-xdr.kql) | Defender XDR | Same-`SessionId` IP change with posture comparison | `EntraIdSignInEvents`, `DeviceInfo`, `AlertEvidence` | Advanced Hunting; Security Reader or higher |
| [post-hop-persistence-audit.kql](queries/remediation/post-hop-persistence-audit.kql) | Sentinel | Successful persistence operations within 2 hours after a suspicious hop, matched by actor or target | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` | Log Analytics Reader |

Run both preflights before deployment. Start with saved hunting queries. The two XDR sign-in hunts preserve the source `Timestamp` and `ReportId` for custom detections. Use the aggregate XDR alert correlation as a saved hunt. Test an appropriate rule window and entity mapping separately for any scheduled rule.

## Live getschema preflight

Run these checks in each target workspace. For Log Analytics, [Setup-EntraLogAnalytics.ps1](Setup-EntraLogAnalytics.ps1) supports `-Mode Preflight` for the schema check and `-Mode ValidateQueries` to run the two Sentinel hunts and persistence audit and report match counts.

1. **Sentinel:** open the workspace's Logs blade and paste `queries/preflight/verify-sentinel-schema.kql`. Run it.
2. **Defender XDR:** open Advanced Hunting and paste `queries/preflight/verify-xdr-schema.kql`. Run block 1 first. Then run block 2 as its own query.
3. Read the `Status` column:
   - `OK`: the column exists with a type the query supports.
   - `MISSING`: a required column is absent. The detection is blind for that signal. Fix the data connector or diagnostic settings before deploying.
   - `OPTIONAL_MISSING`: the query falls back through `column_ifexists`. Note it and move on.
   - `TYPE_MISMATCH`: review. Queries use `tostring()`, `todouble()`, or `toint()` guards, so most mismatches are safe. Confirm the guard applies.
4. In XDR block 2, check `NetworkCoverage`, `UnknownNetworkRows`, and `StarlinkRows` against known traffic. A result of `UNAVAILABLE`, `PARTIAL`, or `NO_DATA` means coverage is missing or incomplete. Check `LatitudeNonNull` and `LongitudeNonNull` before using velocity evidence.

**XDR ASN coverage.** The published [EntraIdSignInEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table) does not list a native ASN column. The hunts use a positive native ASN if available. Otherwise, supply current, complete AS14593 IPv4 and IPv6 route prefixes in the matching `starlinkIPv4Ranges` and `starlinkIPv6Ranges` parameters in each hunt and preflight block 2. An empty list leaves that address family unclassified in the absence of native ASN. A configured list identifies Starlink versus other networks for its family. Exact ASN values and pivots between two other ASNs still require native ASN data. Refresh the prefixes before use and verify the probe against known Starlink sign-ins. Use the Sentinel hunts where native ASN coverage is needed.

In one Log Analytics test workspace, Sentinel passed 38 schema checks and all 23 synthetic checks. Both Sentinel hunts and the persistence audit executed successfully and returned zero matches. All 28 synthetic checks across the three Defender XDR hunts also passed in Log Analytics. Live Defender XDR validation is pending.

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

| Parameter | Default | Effect |
|---|---|---|
| `lookback` | `14d` | Time window for sign-ins, device inventory, alerts, and risk events |
| `hopWindow` | `2h` | Maximum gap between two sign-ins counted as one hop |
| `starlinkAsn` | `"14593"` (Sentinel, string) or `14593` (XDR, integer) | ASN anchor. XDR can use maintained Starlink prefixes when native ASN is unavailable. |
| `velocityThresholdKmH` | `900.0` | Elevated velocity flag. Above 1800 km/h shows `Strong`. Evidence only. |
| `starlinkIPv4Ranges`, `starlinkIPv6Ranges` | `[]` (XDR) | Current AS14593 BGP prefixes for XDR tenants without native ASN data |
| `idleGapSeconds` | `1800` | Sentinel same-session fallback key idle gap |
| `correlationWindow` | `2h` | Alert-to-sign-in time window in the alert correlation query |
| `persistenceWindow` | `2h` | Post-hop persistence audit window |

Tune against your own baseline before alerting. Velocity never escalates a Starlink hop on its own, because LEO gateway hops can look physically impossible.

## Schema and field notes

- **Sentinel:** `AutonomousSystemNumber` is compared as a string. Device fields come from `DeviceDetail`. Location comes from `LocationDetails.geoCoordinates`.
- **Defender XDR:** `EntraIdSignInEvents` uses `EntraIdDeviceId` and integer values for `IsCompliant` and `IsManaged`. `IncidentId` in alert correlation is optional. Use `AlertId` to locate the alert when incident information is unavailable.
- **Authentication outcome:** Hunts and persistence hop selection use successful sign-ins. Use the original sign-in logs to investigate blocked or failed attempts. Sentinel checks risk event correlation IDs for both sign-ins, and missing IDs keep an otherwise low-risk result in `INVESTIGATE`.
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

**What it does not do:** it does not execute KQL, prove KQL syntax, or check column types against a live workspace. A passing run means the repository is structurally sound. It does not mean the queries work. Run the preflight queries in your tenant and test each detection before deploying it.

## MITRE ATT&CK coverage

| Technique | Coverage |
|---|---|
| T1550.001 Application Access Token | Hop and session replay detection |
| T1539 Steal Web Session Cookie | Session IP change with posture change, and replay-type alerts |
| T1557 Adversary-in-the-Middle | ASN shift with unmanaged device, and AiTM-type alerts |
| T1098 Account Manipulation | Post-hop persistence audit |
| T1078 Valid Accounts | Post-hop persistence audit |

## Operational disclaimer

These queries are hunting starters. They require a `getschema` preflight and baseline validation against your tenant's sign-in patterns, device inventory, alert volume, and risk-event volume before you use them for alerting or automated response. Field names vary by tenant and table version. Verdicts are deterministic but not authoritative. A human analyst makes containment decisions. This project is not affiliated with Microsoft or Starlink.

## Further reading

- [Conditional Access blueprint](docs/conditional-access-blueprint.md)
- [SOC triage playbook](docs/soc-triage-playbook.md)

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Albert Jee, AEGIS JEE Advisory LLC.
