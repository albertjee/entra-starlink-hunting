# SOC Triage Playbook

Every primary hunting query and alert-correlation query outputs a `TriageVerdict`. Start from it, then branch on what the evidence shows: dismiss for baseline tuning, or revoke tokens and hunt persistence.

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
| `LOW_SUSPICION` | Same device and OS across dual-ISP or cellular failover (AS14593 plus a secondary ASN). Needs quick verification. |
| `LIKELY_BENIGN` | Pure AS14593 gateway hops with consistent device, OS, and browser and no correlated risk or alert. Sentinel verifies compliance and management from Entra. Defender XDR also checks MDE onboarding. The alert-correlation hunt has a separate travel-alert exception below. |
| `INVESTIGATE` | Mixed network, partial telemetry, or multi-device anomalies that match none of the above. |

## Field meanings

- `Escalate`: for `HIGH_SUSPICION`, the sign-in hunts require a counted alert or risk event. The alert-correlation hunt requires matching impacted device evidence.
- `AlertCount`: distinct alerts for the account in lookback (XDR), or Entra risk events correlated to either sign-in (Sentinel). Any counted event disqualifies `LIKELY_BENIGN` in the sign-in hunts.
- `HighRiskReplayIndicator` (Sentinel): `anomalousToken` or `tokenIssuerAnomaly` risk events. Disqualifies `LIKELY_BENIGN`.
- `PivotNearby` (XDR posture hunt) contributes to the verdict. `StarlinkRiskCorrelated` (Sentinel hop) summarizes travel and replay evidence.

## Alert-correlated findings (starlink-alert-correlation.kql)

The alert query classifies each Starlink-correlated alert with the same verdict set.
Immediate escalation requires the matching account and impacted device on the same alert evidence row. When evidence lists them separately, verify the relationship during triage.

| Finding | Verdict | Action |
|---|---|---|
| Untrusted Starlink sign-in matches an impacted device in the alert evidence for that account | `HIGH_SUSPICION` | Contain now. Revoke sessions and tokens. Hunt persistence. |
| Untrusted Starlink sign-in shares the account and time window | `HIGH_SUSPICION` | Verify the relationship before containment unless there is replay evidence. |
| Missing posture evidence and no confirmed untrusted sign-in | `INVESTIGATE` | Collect device and sign-in evidence before deciding. |
| Replay-type alert (anomalous token, AiTM, session cookie) | `INVESTIGATE` | Revoke tokens as a precaution. Check sign-in timeline. Escalate to Tier 2. |
| Non-travel High or Critical alert on a trusted device | `INVESTIGATE` | Review the alert on its own merits. Posture does not explain it. |
| Travel alert on a trusted device, no replay indicator | `LIKELY_BENIGN` | Spot-check. Dismiss to tune baseline after confirmation. |
| Other alert on a trusted device | `LOW_SUSPICION` | Verify with user. Dismiss if confirmed. |

## Dismissal vs. revocation

Dismiss a risk event or alert after confirming legitimate activity. Contain immediately for an escalated verdict or replay indicator. Verify an uncorroborated high verdict promptly and contain if the user denies the sign-in or the team cannot verify it.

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

- The verdict is resolved as legitimate with confirmation, or
- Containment is complete, persistence is removed, and the user has re-registered phishing-resistant MFA, and
- The ticket records the evidence rows, the decision, and the analyst.

## Do not

- Do not add an IP or geo exclusion as a fix for a Starlink alert.
- Do not dismiss a risk event or alert without confirmation.
- Do not treat an empty persistence audit as proof of safety.
- Do not treat a clean static validation as proof that the queries run in your tenant.
