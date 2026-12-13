# Conditional Access Blueprint: Posture Over Location

## Why VIP geo or IP exclusions are the wrong fix

Starlink (AS14593) egress moves between ground gateways within minutes. IP-based geolocation therefore reports a user in several countries in one hour. Entra ID Protection raises `unlikelyTravel` and `impossibleTravel` on this, and the tempting fix is a VIP exclusion from geo or IP blocks.

That fix is wrong for two reasons:

1. **It removes the control that matters.** An exclusion keyed on location lets any session from an excluded user through, including a stolen token replayed from anywhere.
2. **It blinds the SOC.** Analysts stop seeing travel signals, so real Adversary-in-the-Middle (AiTM) and token replay are lost in the noise.

The replacement is a **device-posture gate**. The user stays productive from any gateway. Access depends on what device is signing in and how it proves itself, not on where the packets exit.

## Target design

| Layer | Control | Purpose |
|---|---|---|
| Legacy auth | Block legacy authentication | Removes the easiest bypass for password-only sign-ins |
| Device | Require Intune compliant device (or Entra hybrid joined where required) | Ties access to a managed, healthy endpoint |
| Strong auth | Phishing-resistant MFA auth strength (FIDO2 or Windows Hello for Business) | Defeats AiTM proxies that relay OTP and push prompts |
| Sign-in risk | Medium: step-up to phishing-resistant MFA. High: block | Splits friction from hard stops |
| User risk | High: require risk remediation through secure reset with phishing-resistant MFA | Works for passwordless users, who must not be forced into a password change |
| Session binding | Token protection (where supported) and sign-in frequency for unmanaged or risky sessions | Limits the value of a stolen refresh or session token |
| Session revocation | Continuous Access Evaluation (CAE), strict enforcement where licensing and clients allow | Revokes access on critical events without waiting for token expiry |
| Egress | Global Secure Access or trusted SASE egress as a trusted network signal | Replaces IP-range trust, which Starlink breaks |

## Policy outline

1. **CA-01 Block legacy authentication.** All users, all cloud apps, grant: block.
2. **CA-02 Require compliant device.** All users, cloud apps in scope, grant: require device marked compliant. Exclude only break-glass accounts, which have their own monitored controls.
3. **CA-03 Phishing-resistant MFA for privileged roles.** Admin roles, grant: phishing-resistant MFA authentication strength.
4. **CA-04 Phishing-resistant MFA for all users.** Staged rollout, grant: phishing-resistant MFA authentication strength.
5. **CA-05 Sign-in risk, medium.** Grant: require phishing-resistant MFA (step-up). Do not block; Starlink hops produce medium risk legitimately.
6. **CA-06 Sign-in risk, high.** Grant: block. Route to SOC.
7. **CA-07 User risk, high.** Grant: require secure password reset with phishing-resistant MFA, then revoke sessions.
8. **CA-08 Sign-in frequency for unmanaged sessions.** Session control: sign-in frequency, shorter lifetime when the device is not compliant.

## Traveler group

Travelers using Starlink are **not** excluded from anything. They receive the same policy as everyone else. The gate is the compliant device and phishing-resistant MFA. A traveler on a managed laptop over Starlink passes CA-02 and CA-04 normally. The same traveler's session replayed from an unmanaged device fails CA-02, and the hunting queries in this repository surface that case as `HIGH_SUSPICION`.

## Validation before enforcement

1. Run each hunting query for 14 days in report-only mode.
2. Review `TriageVerdict` distribution. Expect most Starlink hops to be `LIKELY_BENIGN` or `LOW_SUSPICION`.
3. Confirm `HIGH_SUSPICION` rows correspond to real unmanaged devices before enabling blocks.
4. Enable CA-05 through CA-08 in stages, one ring at a time.

## Constraints

- Licensing: Entra ID P2 for risk-based policies and ID Protection; Intune for compliance; Defender for Endpoint for MDE onboarding status.
- Passwordless users cannot be forced into a password change. Remediation uses secure reset.
- Verify token protection and strict CAE availability in your tenant. Feature status changes.
