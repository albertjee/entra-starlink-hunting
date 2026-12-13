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

- **`Escalate`.** For `HIGH_SUSPICION`, the sign-in hunts require a counted alert or risk event. The alert-correlation hunt requires impacted-device evidence that matches the sign-in account and device within the configured time window.
- **`AlertCount`.** Defender XDR counts distinct account alerts in the lookback window. Sentinel counts Entra risk events correlated to either sign-in. A counted event disqualifies `LIKELY_BENIGN` in these hunts.
- **`HighRiskReplayIndicator` (Sentinel).** Flags `anomalousToken` or `tokenIssuerAnomaly`. Either event disqualifies `LIKELY_BENIGN`.
- `PivotNearby` (XDR posture hunt) contributes to the verdict. `StarlinkRiskCorrelated` (Sentinel hop) summarizes travel and replay evidence.

## Alert-correlated findings (starlink-alert-correlation.kql)

For immediate escalation, confirm that one alert evidence row identifies both the matching account and impacted device. When the query finds account and time proximity alone, verify the relationship during triage.

| Finding | Verdict | Action |
|---|---|---|
| Untrusted Starlink sign-in matches an impacted device in the alert evidence for that account | `HIGH_SUSPICION` | Contain now. Revoke sessions and tokens. Hunt persistence. |
| Untrusted Starlink sign-in shares the account and time window, without matching impacted-device evidence | `HIGH_SUSPICION` | Verify promptly. Contain if the user denies the activity, verification leaves it unresolved, or replay evidence is present. |
| Missing posture evidence and no confirmed untrusted sign-in | `INVESTIGATE` | Collect device and sign-in evidence before deciding. |
| Replay-type alert (anomalous token, AiTM, session cookie) | `INVESTIGATE` | Revoke tokens as a precaution. Check sign-in timeline. Escalate to Tier 2. |
| Non-travel High or Critical alert on a trusted device | `INVESTIGATE` | Review the alert evidence and assess its impact independently of device posture. |
| Travel alert on a trusted device, no replay indicator | `LIKELY_BENIGN` | Spot-check. Dismiss to tune baseline after confirmation. |
| Other alert on a trusted device | `LOW_SUSPICION` | Verify with user. Dismiss if confirmed. |

## Dismissal vs. revocation

Record the evidence for each response decision. Confirm legitimate activity before dismissal. Contain immediately for an escalated verdict or replay indicator. For an uncorroborated high verdict, contact the user promptly and contain if the user denies the sign-in or verification leaves it unresolved.

| Situation | Dismiss (baseline tuning) | Revoke and hunt |
|---|---|---|
| `LIKELY_BENIGN`, spot-check matches the user's pattern | Yes | No |
| `LOW_SUSPICION`, user confirms failover | Yes | No |
| `HIGH_SUSPICION`, escalated | No | Yes, immediately |
| `HIGH_SUSPICION`, without escalation | No | Yes if denied or unresolved after prompt verification |
| `INVESTIGATE`, unexplained | No | Yes, if a replay indicator exists |
| Replay-type alert, any verdict | No | Yes, as a precaution |

## HIGH_SUSPICION

1. Review `Evidence` for network, IP, device, and OS changes. Check whether the verdict is escalated or includes a replay indicator.
2. Contact the user through a known out-of-band channel. If escalation or replay evidence is present, start containment immediately and contact the user in parallel.
3. For an uncorroborated high verdict, contain if the user denies the sign-in or prompt verification leaves the activity unresolved. Use these containment steps:
   - Revoke all sessions and refresh tokens for the user.
   - Reset the password through secure reset, and re-register phishing-resistant MFA.
   - Disable the user if compromise is confirmed or unclear.
4. Run `queries/remediation/post-hop-persistence-audit.kql` for the hop time and the 2 hours after it.
5. Review the audit event IDs, results, and actor or target relationships. Confirm that a successful change belongs to the incident before removing its artifact or changing permissions.
6. Do not dismiss the Entra risk until containment is complete.

## LOW_SUSPICION

1. Verify the failover explanation with the user (dual ISP or cellular backup).
2. If confirmed, dismiss the user risk with a note. Confirmed dismissals help train the ID Protection baseline.
3. If not confirmed, escalate to HIGH_SUSPICION containment.

## LIKELY_BENIGN

1. Spot-check one or two rows against the user's normal pattern.
2. Dismiss the risk event if the device is managed and compliant and the pattern matches prior activity.
3. Record the pattern in baseline notes so future hops are recognized faster.

## INVESTIGATE

1. Pull the full sign-in timeline for the user for the lookback period.
2. Check device inventory for recent enrollment or join changes.
3. Check whether a new device or browser appeared in the same window.
4. Escalate to Tier 2 if unresolved within one business day. Move to the HIGH_SUSPICION path if any indicator appears.

## Evidence to collect

- Sign-in rows: timestamps, IP, ASN or network classification, device ID, OS, browser, user agent, app, session identifiers, and authentication outcome. Review blocked and failed attempts in the original logs alongside the successful sign-ins used by the hunts.
- Alert rows: AlertId, IncidentId, Title, Category, Severity, ServiceSource, and timestamps.
- Risk events: type, detection time, and state.
- Device record: compliance, management, trust type, and MDE onboarding status.
- Audit events for the post-hop window.

## Closure criteria

Close the case after confirming legitimate activity or completing containment, removing any confirmed persistence, and having the user re-register phishing-resistant MFA as applicable. Record the evidence, disposition, and responsible analyst in the incident ticket.

## Do not

- Do not add an IP or geo exclusion as a fix for a Starlink alert.
- Do not dismiss a risk event or alert without confirmation.
- Do not treat an empty persistence audit as proof of safety.
- Do not treat a clean static validation as proof that the queries run in your tenant.

Copyright (c) 2026 Albert Jee, AEGIS JEE Advisory LLC.
