<div align="center">
  <img src="../assets/aegis-logo.png" alt="AEGIS Agent Identity Governance logo" width="220">
</div>

# SOC Triage Playbook

Use `TriageVerdict` to prioritize Starlink-related sign-in and alert findings. Review the supporting identity, device, and session evidence before recording a disposition. Verify legitimate activity before dismissal and use corroborated replay evidence to initiate containment and a persistence hunt.

```mermaid
flowchart TD
    A[Hunt row or AlertInfo/AlertEvidence finding] --> B{TriageVerdict}
    B -->|HIGH_SUSPICION| C{Escalate = true?}
    C -->|Yes| D[Immediate containment and user verification]
    C -->|No| E[Verify sign-in and contain if denied or unresolved]
    D --> F[Hunt persistence: 2h post-hop window]
    E --> F
    B -->|LOW_SUSPICION| G[Verify failover with user out of band]
    G --> H{Confirmed legitimate?}
    H -->|Yes| I[Dismiss risk to tune baseline]
    H -->|No| E
    B -->|LIKELY_BENIGN| J[Spot-check, then dismiss to tune baseline]
    B -->|INVESTIGATE| K[Collect evidence, escalate to Tier 2]
    K --> L{Explained?}
    L -->|Yes| I
    L -->|No| E
```

## Verdict definitions

| Verdict | Meaning |
|---|---|
| `HIGH_SUSPICION` | An ASN shift with a Starlink or secondary ASN, paired with a blank or unmanaged device or a non-onboarded MDE status. Also OS or user-agent divergence on an unmanaged endpoint. |
| `LOW_SUSPICION` | The same device and OS appear across a change consistent with dual-ISP or cellular failover. Verify the network change promptly. |
| `LIKELY_BENIGN` | Pure AS14593 gateway hops with consistent device, OS, and browser and no correlated risk or alert. Sentinel verifies compliance and management from Entra. Defender XDR also checks MDE onboarding. The alert-correlation hunt has a separate travel-alert exception below. |
| `INVESTIGATE` | Mixed network, partial telemetry, or multi-device anomalies that match none of the above. |

## Field meanings

- **`Escalate`.** For `HIGH_SUSPICION`, Sentinel requires a risk event linked by correlation ID. Defender XDR requires alert evidence that matches the account and impacted device within the configured time window. Nearby risk without a correlation ID and account-only alerts provide investigation context.
- **`AlertCount`.** The Defender XDR sign-in hunts count distinct account alerts within two hours before or after the sign-in by default. Sentinel counts Entra risk events correlated to either sign-in. A counted event disqualifies `LIKELY_BENIGN` in these hunts.
- **`HighRiskReplayIndicator` (Sentinel).** Flags `anomalousToken` or `tokenIssuerAnomaly`. Either event disqualifies `LIKELY_BENIGN`.
- `PivotNearby` (XDR posture hunt) contributes to the verdict. `StarlinkRiskCorrelated` (Sentinel hop) summarizes travel and replay evidence.

## Alert-correlated findings (starlink-alert-correlation.kql)

For immediate escalation, confirm that one alert evidence row identifies both the matching account and impacted device. When the query finds account and time proximity alone, verify the relationship during triage.

`AlertClassification` reports `Replay`, `Travel`, or `Unclassified`. `AlertClassificationSource` shows whether an observed category and service mapping (`StructuredMetadata`) or a title keyword (`Title`) determined the class. For `Unclassified` alerts, use the severity and other evidence to guide triage. Replay evidence takes precedence when the signals disagree.

High and Critical alerts require a recognized travel title to qualify for travel classification. A mapped alert at either severity with no travel title stays in the investigation path when the device is trusted.

The shipped mapping is empty until exact category and service pairs can be verified in Defender XDR. The hunt uses title keywords in the meantime.

| Finding | Verdict | Action |
|---|---|---|
| Untrusted Starlink sign-in matches an impacted device in the alert evidence for that account | `HIGH_SUSPICION` | Contain now. Revoke sessions and tokens. Hunt persistence. |
| Untrusted Starlink sign-in shares the account and time window, without matching impacted-device evidence | `HIGH_SUSPICION` | Verify promptly. Contain if the user denies the activity, verification leaves it unresolved, or replay evidence is present. |
| Missing posture evidence and no confirmed untrusted sign-in | `INVESTIGATE` | Collect device and sign-in evidence before deciding. |
| Replay-type alert (anomalous token, AiTM, session cookie) | `INVESTIGATE` | Check the sign-in timeline and escalate to Tier 2. Contain promptly when corroborated. |
| High or Critical alert on a trusted device without a recognized travel title | `INVESTIGATE` | Review the alert evidence and assess its impact independently of device posture. |
| Travel alert on a trusted device, no replay indicator | `LIKELY_BENIGN` | Spot-check. Dismiss to tune baseline after confirmation. |
| Other alert on a trusted device | `LOW_SUSPICION` | Verify with user. Dismiss if confirmed. |

## Dismissal vs. revocation

Record the evidence for each response decision. Confirm legitimate activity before dismissal. Contain immediately for an escalated verdict or independently verified replay evidence. Corroborate a replay indicator by matching it to the investigated sign-in, device, or session in the event timeline. For an uncorroborated high verdict, contact the user promptly and contain if the user denies the sign-in or verification leaves it unresolved.

| Situation | Dismiss (baseline tuning) | Revoke and hunt |
|---|---|---|
| `LIKELY_BENIGN`, spot-check matches the user's pattern | Yes | No |
| `LOW_SUSPICION`, user confirms failover | Yes | No |
| `HIGH_SUSPICION`, escalated | No | Yes, immediately |
| `HIGH_SUSPICION`, without escalation | No | Yes if denied or unresolved after prompt verification |
| `INVESTIGATE`, unexplained | No | Yes, when replay evidence is corroborated |
| Replay-type alert, any verdict | No | Verify its link to the investigated activity, then contain if corroborated |

The table covers session revocation and evidence collection. Account disablement requires a separate incident lead decision based on evidence of active compromise.

## HIGH_SUSPICION

1. Review `Evidence` for network, IP, device, and OS changes. Check whether the verdict is escalated or includes a replay indicator.
2. Contact the user through a known out-of-band channel. If `Escalate = true` or replay evidence has been corroborated, start containment immediately and contact the user in parallel.
3. For an uncorroborated high verdict, contain if the user denies the sign-in or prompt verification leaves the activity unresolved. Use these containment steps:
   - Revoke all sessions and refresh tokens for the user.
   - Reset the password through secure reset, and re-register phishing-resistant MFA.
   - Escalate any account disablement to the incident lead. Record the evidence of active compromise and the approval before disabling the account.
4. Run `queries/remediation/post-hop-persistence-audit.kql` and filter the results to the incident account and `HopTime`. The query matches audit events within `persistenceWindow` after each candidate hop.
5. Review the audit event IDs, results, and actor or target relationships. Confirm that a successful change belongs to the incident before removing its artifact or changing permissions.
6. Do not dismiss the Entra risk until containment is complete.

## LOW_SUSPICION

1. Verify the failover explanation with the user (dual ISP or cellular backup).
2. If confirmed, dismiss the user risk with a note. Confirmed dismissals help train the ID Protection baseline.
3. If not confirmed, escalate to HIGH_SUSPICION containment.

## LIKELY_BENIGN

1. Spot-check one or two rows against the user's normal pattern.
2. Review any risk event separately. Dismiss it only after corroborating that it describes the verified legitimate activity.
3. Record the pattern in baseline notes so future hops are recognized faster.

## INVESTIGATE

1. Pull the full sign-in timeline for the user for the lookback period.
2. Check device inventory for recent enrollment or join changes.
3. Check whether a new device or browser appeared in the same window.
4. Escalate to Tier 2 if unresolved within one business day. Move to the HIGH_SUSPICION path if evidence meets the high-suspicion criteria or corroborates replay.

## Evidence to collect

- Sign-in rows: timestamps, IP, ASN or network classification, device ID, OS, browser, user agent, app, session identifiers, and authentication outcome. Review blocked and failed attempts in the original logs alongside the successful sign-ins used by the hunts.
- Alert rows: AlertId, IncidentId, Title, Category, Severity, ServiceSource, and timestamps.
- Risk events: type, detection time, and state.
- Device record: compliance, management, trust type, and MDE onboarding status.
- Audit events for the post-hop window.

## Closure criteria

Close the case after confirming legitimate activity or completing containment, removing any confirmed persistence, and having the user re-register phishing-resistant MFA as applicable. Record the evidence, disposition, and responsible analyst in the incident ticket.

## Do not

- Keep broad IP or geography exclusions out of Starlink alert response. Use the scoped traveler policy in the [Conditional Access blueprint](conditional-access-blueprint.md#traveler-exclusion-from-ip-geo-blocks) when access requirements justify an exception.
- Do not dismiss a risk event or alert without confirmation.
- Do not treat an empty persistence audit as proof of safety.
- Do not treat a clean static validation as proof that the queries run in your tenant.

Copyright (c) 2026 Albert Jee, AEGIS JEE Advisory LLC.
