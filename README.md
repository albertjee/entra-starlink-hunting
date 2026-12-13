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

Starlink routes user egress across ground gateways within minutes. IP-based geolocation reads this as travel, so Entra ID Protection raises `unlikelyTravel` and `impossibleTravel`. The usual response is a VIP exclusion, which also blinds analysts to real replay.

This pack takes the opposite approach. Each sign-in pair is classified by **device posture** (compliance, management, MDE onboarding, OS, browser), not by location. Every primary hunting and alert-correlation query outputs a deterministic `TriageVerdict`:

| Verdict | Meaning |
|---|---|
| `HIGH_SUSPICION` | ASN shift paired with a blank, unmanaged, or non-Onboarded device, or OS or User-Agent divergence on an unmanaged endpoint. Escalated when alerts exist (`Escalate = true`). |
| `LOW_SUSPICION` | Same device and OS across dual-ISP or cellular failover. Quick verification. |
| `LIKELY_BENIGN` | Pure AS14593 gateway hops on a compliant, managed, MDE-onboarded endpoint, with consistent posture and no replay indicator or alert. |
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
        X1[AADSignInEventsBeta] --> X2[Hop and session pairing]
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
| [verify-sentinel-schema.kql](queries/preflight/verify-sentinel-schema.kql) | Sentinel | `getschema` check of the columns the Sentinel queries use (`SessionId`, `CorrelationId`, `IPAddress`, `AutonomousSystemNumber`, `DeviceDetail`, `LocationDetails`) | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents` | Log Analytics Reader |
| [verify-xdr-schema.kql](queries/preflight/verify-xdr-schema.kql) | Defender XDR | `getschema` check of XDR columns and types, plus a value probe for guarded fields | `AADSignInEventsBeta`, `DeviceInfo`, `AlertInfo`, `AlertEvidence` | Advanced Hunting; Security Reader or higher |
| [starlink-hop-vs-replay.kql](queries/sentinel/starlink-hop-vs-replay.kql) | Sentinel | Pairs Starlink hops per user, scores ASN, device, OS, velocity, and correlated Entra risk | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents` | Log Analytics Reader; Entra ID P2 for risk events |
| [same-session-ip-hop-sentinel.kql](queries/sentinel/same-session-ip-hop-sentinel.kql) | Sentinel | Same-session IP change, works without Starlink | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents` | Log Analytics Reader |
| [starlink-device-posture-hunt.kql](queries/defender-xdr/starlink-device-posture-hunt.kql) | Defender XDR | Starlink sign-ins enriched with device inventory and posture, with per-account alert counts | `AADSignInEventsBeta`, `DeviceInfo`, `AlertEvidence` | Advanced Hunting; Security Reader or higher |
| [starlink-alert-correlation.kql](queries/defender-xdr/starlink-alert-correlation.kql) | Defender XDR | Joins `AlertEvidence` to `AlertInfo` on `AlertId`, correlates by `AccountUpn` with Starlink posture and MDE onboarding | `AADSignInEventsBeta`, `DeviceInfo`, `AlertEvidence`, `AlertInfo` | Advanced Hunting; Security Reader or higher |
| [same-session-ip-hop-xdr.kql](queries/defender-xdr/same-session-ip-hop-xdr.kql) | Defender XDR | Same-`SessionId` IP change with posture comparison | `AADSignInEventsBeta`, `DeviceInfo`, `AlertEvidence` | Advanced Hunting; Security Reader or higher |
| [post-hop-persistence-audit.kql](queries/remediation/post-hop-persistence-audit.kql) | Sentinel | Persistence operations within 2 hours after a suspicious hop (multi-ASN or unmanaged) | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` | Log Analytics Reader |

Deploy Sentinel queries as scheduled analytics rules. Deploy XDR queries as custom detections or saved advanced hunting queries. Run the preflight queries first.

## Live getschema preflight

Run these checks in each target workspace. For Log Analytics, [Setup-EntraLogAnalytics.ps1](Setup-EntraLogAnalytics.ps1) supports `-Mode Preflight` for the schema check and `-Mode ValidateQueries` to run the two Sentinel hunts and persistence audit and report match counts.

1. **Sentinel:** open the workspace's Logs blade and paste `queries/preflight/verify-sentinel-schema.kql`. Run it.
2. **Defender XDR:** open Advanced Hunting and paste `queries/preflight/verify-xdr-schema.kql`. Run block 1 first. Then run block 2 as its own query.
3. Read the `Status` column:
   - `OK`: the column exists with a type the query supports.
   - `MISSING`: a required column is absent. The detection is blind for that signal. Fix the data connector or diagnostic settings before deploying.
   - `OPTIONAL_MISSING`: the query falls back through `column_ifexists`. Note it and move on.
   - `TYPE_MISMATCH`: review. Queries use `tostring()`, `todouble()`, or `toint()` guards, so most mismatches are safe. Confirm the guard applies.
4. For XDR block 2, check that `LatitudeNonNull` and `LongitudeNonNull` are not zero before trusting velocity. Zero means velocity is `None` by design, not a bug.

**Migration note:** Microsoft is moving Entra sign-in data to `EntraIdSignInEvents`. The XDR preflight covers `AADSignInEventsBeta` only. If your tenant has both tables, run the same check against `EntraIdSignInEvents` and keep sources consistent.

In one test Log Analytics workspace, all 24 schema checks passed. Both Sentinel hunts and the persistence audit ran successfully and returned zero matches. Validation against known matching events and live Defender XDR validation are pending.

## Required log tables and licensing

- **Sentinel workspace:** Entra ID diagnostic settings sending `SignInLogs`, `NonInteractiveUserSignInLogs`, `AuditLogs`, and `UserRiskEvents` (or `RiskyUsers` where applicable).
- **Entra ID P2:** required for Identity Protection risk events.
- **Defender XDR:** Advanced Hunting, with Microsoft Defender for Endpoint for `DeviceInfo`.
- **Intune:** compliance signals.

## Parameter guide

Each query declares its parameters at the top.

| Parameter | Default | Effect |
|---|---|---|
| `lookback` | `14d` | Time window for sign-ins, device inventory, alerts, and risk events |
| `hopWindow` | `2h` | Maximum gap between two sign-ins counted as one hop |
| `starlinkAsn` | `"14593"` (Sentinel, string) or `14593` (XDR, integer) | ASN anchor. Do not replace with CIDR ranges; Starlink ranges change. |
| `velocityThresholdKmH` | `900.0` | Elevated velocity flag. Above 1800 km/h shows `Strong`. Evidence only. |
| `idleGapSeconds` | `1800` | Sentinel same-session fallback key idle gap |
| `correlationWindow` | `2h` | Alert-to-sign-in time window in the alert correlation query |
| `persistenceWindow` | `2h` | Post-hop persistence audit window |

Tune against your own baseline before alerting. Velocity never escalates a Starlink hop on its own, because LEO gateway hops can look physically impossible.

## Schema and field notes

- **Sentinel:** `AutonomousSystemNumber` is compared as a string. Device fields come from `DeviceDetail`. Location comes from `LocationDetails.geoCoordinates`.
- **Defender XDR:** `NetworkAutonomousSystemNumber` is an integer. Identity and device fields include `AccountUpn`, `EntraDeviceId`, `IsCompliant`, `DeviceTrustType`, `OSPlatform`, `Browser`, `Application`, and `SessionId`.
- **DeviceInfo:** deduplicated with `summarize arg_max(Timestamp, ...) by AadDeviceId` over `lookback`, then left-joined on `EntraDeviceId == AadDeviceId`.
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
