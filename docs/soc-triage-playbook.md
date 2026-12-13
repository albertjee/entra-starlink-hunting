# SOC Triage Playbook

Every primary hunting query outputs a `TriageVerdict`. Use it to choose the path below.

```mermaid
flowchart TD
    A[Alert or hunt row] --> B{TriageVerdict}
    B -->|HIGH_SUSPICION| C[Contain now]
    B -->|LOW_SUSPICION| D[Verify with user out of band]
    B -->|LIKELY_BENIGN| E[Dismiss after spot check]
    B -->|INVESTIGATE| F[Collect evidence, escalate to Tier 2]
    C --> G[Hunt persistence 2h window]
    D --> H{Confirmed legitimate?}
    H -->|Yes| I[Dismiss risk to train baseline]
    H -->|No| C
    E --> I
    F --> J{Explained?}
    J -->|Yes| I
    J -->|No| C
```

## Verdict definitions

| Verdict | Meaning |
|---|---|
| `HIGH_SUSPICION` | Starlink or other ASN pivot paired with a blank or unmanaged device, or OS or user-agent divergence on an unmanaged endpoint |
| `LOW_SUSPICION` | Same device and OS across a dual-ISP or cellular failover (AS14593 plus a mobile carrier ASN) |
| `LIKELY_BENIGN` | Pure AS14593 gateway hops on one compliant, managed, and (in XDR) MDE-onboarded device with consistent OS and browser |
| `INVESTIGATE` | Mixed network or multi-device anomalies that match none of the above |

`StarlinkRiskCorrelated` (Sentinel hop query) and `PivotNearby` (XDR posture hunt) are supporting evidence. They do not change the verdict.

## HIGH_SUSPICION

1. Confirm the hop: review `Evidence` for ASN, IP, device, and OS changes.
2. Contact the user out of band (phone or known manager channel), not by replying to email.
3. If the user did not sign in from the unmanaged endpoint, contain:
   - Revoke all sessions for the user.
   - Reset the password through secure reset and re-register phishing-resistant MFA.
   - Disable the user if compromise is confirmed or unclear.
4. Run `queries/remediation/post-hop-persistence-audit.kql` for the hop time and 2 hours after.
5. For any persistence hit (new security info, admin registration, consent, or service principal app role), remove the artifact and review the principal's permissions.
6. Do not dismiss the Entra risk until containment is complete.

## LOW_SUSPICION

1. Verify the failover explanation with the user (dual ISP or cellular backup).
2. If confirmed, dismiss the user risk with a note. Confirmed-legitimate dismissals help train the ID Protection baseline.
3. If not confirmed, escalate to HIGH_SUSPICION containment.

## LIKELY_BENIGN

1. Spot-check one or two rows against the user's normal pattern.
2. Dismiss the risk event if the device is managed and compliant and the pattern matches prior activity.
3. Record the pattern in your baseline notes so future hops are recognized faster.

## INVESTIGATE

1. Pull the full sign-in timeline for the user for the lookback period.
2. Check device inventory for recent enrollment or join changes.
3. Check whether a new device or browser was added in the same window.
4. Escalate to Tier 2 if unresolved in one business day. Escalate to HIGH_SUSPICION path if any indicator appears.

## Evidence to collect

- Sign-in rows: timestamps, IP, ASN, device ID, OS, browser, user agent, app, and session identifiers.
- Risk events: type, detection time, and state.
- Device record: compliance, management, trust type, and MDE onboarding status.
- Audit events for the post-hop window.

## Closure criteria

- The verdict is resolved as legitimate with confirmation, or
- Containment is complete, persistence is removed, and the user has re-registered phishing-resistant MFA, and
- The ticket records the evidence rows, the decision, and the analyst.

## Do not

- Do not add an IP or geo exclusion as a fix for a Starlink alert.
- Do not dismiss a risk event without confirmation.
- Do not treat an empty persistence audit as proof of safety.
