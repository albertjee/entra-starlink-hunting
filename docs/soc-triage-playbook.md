# SOC Triage Playbook

Every primary hunting query and alert-correlation query outputs a `TriageVerdict`. Start from it, then branch on what the evidence shows: dismiss for baseline tuning, or revoke tokens and hunt persistence.

```mermaid
flowchart TD
    A[Hunt row or AlertInfo/AlertEvidence finding] --> B{TriageVerdict}
    B -->|HIGH_SUSPICION| C{Escalate = true?}
    C -->|Yes| D[Immediate containment: revoke sessions and tokens]
    C -->|No| E[Contain: revoke sessions, verify with user]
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
| `HIGH_SUSPICION` | An ASN shift with a Starlink or secondary ASN, paired with a blank or unmanaged device or a non-Onboarded MDE status. Also OS or User-Agent divergence on an unmanaged endpoint. `Escalate = true` when AlertCount > 0. |
| `LOW_SUSPICION` | Same device and OS across dual-ISP or cellular failover (AS14593 plus a secondary ASN). Needs quick verification. |
| `LIKELY_BENIGN` | Pure AS14593 gateway hops on one compliant, managed, MDE-onboarded endpoint, with consistent OS and browser and no high-risk replay indicator or alert. |
| `INVESTIGATE` | Mixed network, partial telemetry, or multi-device anomalies that match none of the above. |

## Field meanings

- `Escalate`: true only for `HIGH_SUSPICION` with at least one alert or correlated risk event.
- `AlertCount`: distinct alerts for the account in lookback (XDR), or correlated Entra risk events (Sentinel). Any alert disqualifies `LIKELY_BENIGN`.
- `HighRiskReplayIndicator` (Sentinel): `anomalousToken` or `tokenIssuerAnomaly` risk events. Disqualifies `LIKELY_BENIGN`.
- `PivotNearby` (XDR posture hunt), `StarlinkRiskCorrelated` (Sentinel hop): supporting evidence only. They do not change the verdict.

## Alert-correlated findings (starlink-alert-correlation.kql)

The alert query classifies each Starlink-correlated alert with the same verdict set.

| Finding | Verdict | Action |
|---|---|---|
| Untrusted Starlink sign-in within window of the alert | `HIGH_SUSPICION` | Contain now. Revoke sessions and tokens. Hunt persistence. |
| Replay-type alert (anomalous token, AiTM, session cookie) | `INVESTIGATE` | Revoke tokens as a precaution. Check sign-in timeline. Escalate to Tier 2. |
| Non-travel High or Critical alert on a trusted device | `INVESTIGATE` | Review the alert on its own merits. Posture does not explain it. |
| Travel alert on a trusted device, no replay indicator | `LIKELY_BENIGN` | Spot-check. Dismiss to tune baseline after confirmation. |
| Other alert on a trusted device | `LOW_SUSPICION` | Verify with user. Dismiss if confirmed. |

## Dismissal vs. revocation

Dismiss a risk event or alert to tune the baseline only after the verdict and evidence support it. Revoke tokens and hunt persistence whenever a HIGH verdict or replay indicator appears.

| Situation | Dismiss (baseline tuning) | Revoke and hunt |
|---|---|---|
| `LIKELY_BENIGN`, spot-check matches the user's pattern | Yes | No |
| `LOW_SUSPICION`, user confirms failover | Yes | No |
| `HIGH_SUSPICION`, any | No | Yes |
| `INVESTIGATE`, unexplained | No | Yes, if a replay indicator exists |
| Replay-type alert, any verdict | No | Yes, as a precaution |

## HIGH_SUSPICION

1. Confirm the hop. Review `Evidence` for ASN, IP, device, and OS changes.
2. Contact the user out of band (phone or a known manager channel), not by replying to email.
3. If the user did not sign in from the unmanaged endpoint, contain:
   - Revoke all sessions and refresh tokens for the user.
   - Reset the password through secure reset, and re-register phishing-resistant MFA.
   - Disable the user if compromise is confirmed or unclear.
4. Run `queries/remediation/post-hop-persistence-audit.kql` for the hop time and the 2 hours after it.
5. For any persistence hit (new security info, admin registration, consent, or service principal app role), remove the artifact and review the principal's permissions.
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

- Sign-in rows: timestamps, IP, ASN, device ID, OS, browser, user agent, app, and session identifiers.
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
