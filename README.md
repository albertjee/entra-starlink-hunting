# entra-starlink-hunting

[![Validate KQL Pack](https://github.com/albertjee/entra-starlink-hunting/actions/workflows/validate.yml/badge.svg)](https://github.com/albertjee/entra-starlink-hunting/actions/workflows/validate.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![PowerShell 7+](https://img.shields.io/badge/PowerShell-7%2B-5391FE?logo=powershell&logoColor=white)](tests/Validate-KqlPack.ps1)
[![Language: KQL](https://img.shields.io/badge/Language-KQL-blue)](queries)
[![Microsoft Sentinel](https://img.shields.io/badge/Microsoft-Sentinel-0078D4?logo=microsoftazure&logoColor=white)](queries/sentinel)
[![Defender XDR](https://img.shields.io/badge/Microsoft-Defender%20XDR-0078D4?logo=microsoft&logoColor=white)](queries/defender-xdr)
[![Entra ID](https://img.shields.io/badge/Entra%20ID-Conditional%20Access-0078D4)](docs/conditional-access-blueprint.md)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1550.001%20%7C%20T1539%20%7C%20T1557-red)](#mitre-attck-coverage)

A device-posture-first KQL detection and hunting pack for Microsoft Sentinel and Microsoft Defender XDR. It separates benign Starlink (AS14593) gateway hops from genuine session hijacking such as Adversary-in-the-Middle (AiTM) and token replay.

## Executive overview

Starlink routes user egress across ground gateways within minutes. IP-based geolocation reads this as travel, so Entra ID Protection raises `unlikelyTravel` and `impossibleTravel`. The usual response is a VIP exclusion, which also blinds analysts to real replay.

This pack takes the opposite approach. Each sign-in pair is classified by **device posture** (compliance, management, MDE onboarding, OS, browser), not by location. Every primary hunting query outputs a deterministic `TriageVerdict`:

| Verdict | Meaning |
|---|---|
| `HIGH_SUSPICION` | ASN pivot with a blank or unmanaged device, or OS or user-agent divergence on an unmanaged endpoint |
| `LOW_SUSPICION` | Same device and OS across dual-ISP or cellular failover |
| `LIKELY_BENIGN` | Pure AS14593 gateway hops on a compliant, managed, consistent endpoint |
| `INVESTIGATE` | Anything that matches none of the above |

## Architecture

```mermaid
flowchart LR
    A[Entra sign-in logs] --> B[Sentinel: SigninLogs and AADNonInteractiveUserSignInLogs]
    A2[Entra sign-in events] --> C[Defender XDR: AADSignInEventsBeta]
    D[Entra ID Protection] --> B2[AADUserRiskEvents]
    E[Defender for Endpoint] --> F[DeviceInfo]
    B --> G[Hop and session pairing]
    B2 --> G
    C --> H[Hop and session pairing]
    F --> H
    G --> I[TriageVerdict]
    H --> I
    I --> J[SOC triage playbook]
    J --> K[Persistence audit: AuditLogs]
```

```text
Sign-in -> pair consecutive events per user or session
        -> posture + ASN + geo velocity -> TriageVerdict
        -> HIGH: contain, audit persistence
        -> LOW / INVESTIGATE: verify, escalate
        -> BENIGN: spot-check, dismiss
```

## Repository map

```text
entra-starlink-hunting/
├── README.md
├── LICENSE
├── queries/
│   ├── sentinel/
│   │   ├── starlink-hop-vs-replay.kql
│   │   └── same-session-ip-hop-sentinel.kql
│   ├── defender-xdr/
│   │   ├── starlink-device-posture-hunt.kql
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

| File | Platform | Purpose | Required tables | Permissions |
|---|---|---|---|---|
| [starlink-hop-vs-replay.kql](queries/sentinel/starlink-hop-vs-replay.kql) | Sentinel | Pairs Starlink hops per user, scores ASN, device, OS, and velocity, correlates Entra risk | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADUserRiskEvents` | Log Analytics Reader; Entra ID P2 for risk events |
| [same-session-ip-hop-sentinel.kql](queries/sentinel/same-session-ip-hop-sentinel.kql) | Sentinel | Generic same-session IP change, works without Starlink | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | Log Analytics Reader |
| [starlink-device-posture-hunt.kql](queries/defender-xdr/starlink-device-posture-hunt.kql) | Defender XDR | Starlink sign-ins enriched with device inventory and posture state | `AADSignInEventsBeta`, `DeviceInfo` | Advanced Hunting; Security Reader or higher |
| [same-session-ip-hop-xdr.kql](queries/defender-xdr/same-session-ip-hop-xdr.kql) | Defender XDR | Same-SessionId IP change with posture comparison | `AADSignInEventsBeta`, `DeviceInfo` | Advanced Hunting; Security Reader or higher |
| [post-hop-persistence-audit.kql](queries/remediation/post-hop-persistence-audit.kql) | Sentinel | Persistence operations within 2 hours after a multi-ASN hop | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` | Log Analytics Reader |

Deploy Sentinel queries as scheduled analytics rules. Deploy XDR queries as custom detections or advanced hunting saved queries.

## Field and schema notes

- **Sentinel:** `AutonomousSystemNumber` is compared as a string (`"14593"`). Device fields come from `DeviceDetail`.
- **Defender XDR:** `NetworkAutonomousSystemNumber` is an integer (`14593`). Identity and device fields include `AccountUpn`, `EntraDeviceId`, `IsCompliant`, `DeviceTrustType`, `OSPlatform`, `Browser`, `Application`, and `SessionId`.
- **Schema drift:** optional fields use `column_ifexists()`, so a missing column degrades the signal rather than breaking the query.
- **Latitude and Longitude in `AADSignInEventsBeta`:** the names are read with `column_ifexists`. Confirm them in your tenant. If absent, velocity shows `None`.
- **Session key (Sentinel):** `SessionId`, then `CorrelationId`, then a fallback of user, device, user agent, and app with a 30-minute idle gap. `CorrelationId` is usually unique per sign-in event, so the pairing yield from that tier is low.

## Parameters

Each query declares its parameters at the top:

| Parameter | Default | Effect |
|---|---|---|
| `lookback` | `14d` | Time window for sign-ins, device inventory, and risk events |
| `hopWindow` | `2h` | Maximum gap between two sign-ins counted as one hop |
| `velocityThresholdKmH` | `900.0` | Elevated velocity flag. Above 1800 km/h shows `Strong`. Evidence only |
| `starlinkAsn` | `"14593"` (Sentinel) or `14593` (XDR) | ASN anchor. Do not replace with CIDR ranges; Starlink ranges change |
| `idleGapSeconds` | `1800` | Sentinel same-session fallback key idle gap |
| `persistenceWindow` | `2h` | Post-hop persistence audit window |

Tune against your own baseline before alerting. Velocity never escalates a Starlink hop on its own, because LEO gateway hops can look physically impossible.

## Prerequisites

- Microsoft Sentinel workspace with Entra ID diagnostic settings sending `SignInLogs`, `NonInteractiveUserSignInLogs`, `AuditLogs`, and `RiskyUsers` or `UserRiskEvents` where applicable.
- Entra ID P2 for Identity Protection risk events.
- Microsoft Defender XDR with Advanced Hunting and Microsoft Defender for Endpoint for `DeviceInfo`.
- Intune for compliance signals.

## Validation

```powershell
pwsh -NoProfile -File ./tests/Validate-KqlPack.ps1
```

The script checks:

- Every expected file exists and is non-empty.
- No placeholder tokens (`TODO`, `FIXME`, `<tenant>`, `example.com`) in `.kql` files.
- Sentinel queries do not reference XDR-only columns, and XDR queries do not reference Sentinel-only columns.
- Every relative link in this README resolves.

The script validates structure and schema hygiene. It does not run the queries against a tenant.

## MITRE ATT&CK coverage

| Technique | Coverage |
|---|---|
| T1550.001 Application Access Token | Hop and session replay detection |
| T1539 Steal Web Session Cookie | Session IP change with posture change |
| T1557 Adversary-in-the-Middle | ASN pivot with unmanaged device |
| T1098 Account Manipulation | Post-hop persistence audit |
| T1078 Valid Accounts | Post-hop persistence audit |

## Operational disclaimer

These queries are hunting starters. They require baseline validation against your tenant's sign-in patterns, device inventory, and risk-event volume before you use them for alerting or automated response. Field names vary by tenant and table version. Verdicts are deterministic but not authoritative; a human analyst makes containment decisions. This project is not affiliated with Microsoft or Starlink.

## Further reading

- [Conditional Access blueprint](docs/conditional-access-blueprint.md)
- [SOC triage playbook](docs/soc-triage-playbook.md)

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Albert Jee, AEGIS JEE Advisory LLC.
