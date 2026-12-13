# Conditional Access Blueprint: Posture Over Location

## Why VIP geo or IP exclusions are the wrong fix

Starlink (AS14593) egress can move between ground gateways within minutes. IP-based geolocation may report one user in several countries within an hour and contribute to detections such as `unlikelyTravel` and `mcasImpossibleTravel`.

That fix fails for two reasons:

1. **It removes the control that matters.** A location-keyed exclusion lets any session from an excluded user through, including a stolen token replayed from anywhere.
2. **It blinds the SOC.** Analysts stop seeing travel and replay signals, so AiTM and token replay disappear into the noise.

The replacement is a **device-posture gate**. The user stays productive from any gateway. Access depends on what device signs in and how it proves itself. Where the packets exit does not decide access.

## Traveler exclusion from IP geo-blocks

Travelers may be excluded from **IP and geographic location blocks only**. They stay subject to every posture, MFA, risk, and session control.

- Exclusion removes the false positive. A Starlink hop no longer blocks a legitimate traveler.
- Posture gates remain. A traveler on an unmanaged device over Starlink still fails the compliant-device requirement.
- Hunting still runs. The detection pack keeps producing `TriageVerdict` for these users, so replay is still visible.

Keep the exclusion group small, named, reviewed quarterly, and covered by the same alerting as everyone else.

## Target design

| Layer | Control | Purpose |
|---|---|---|
| Legacy auth | Block legacy authentication | Removes the easiest password-only bypass |
| Device | Require an Intune compliant device, or Entra hybrid joined where required | Ties access to a managed, healthy endpoint |
| Strong auth | Phishing-resistant MFA (FIDO2 security key or Windows Hello for Business) via authentication strength | Defeats AiTM proxies that relay OTP and push prompts |
| Sign-in risk, Medium | Step-up to phishing-resistant MFA | Adds friction without blocking legitimate Starlink hops |
| Sign-in risk, High | Block, and route to SOC | Stops the session before it lands |
| User risk, High | Require risk remediation with an appropriate authentication strength | Entra revokes passwordless users' sessions and requires reauthentication. Users with passwords complete a secure password change after MFA. |
| Session binding | Token protection where supported, and sign-in frequency for unmanaged or risky sessions | Limits the value of a stolen refresh or session token |
| Session revocation | Continuous Access Evaluation (CAE) on supported clients and resources | Reevaluates access on critical events without waiting for token expiry. Strict location enforcement is a separate CAE setting for supported IP-based policies. |
| Egress | Global Secure Access or trusted SASE egress as the trusted network signal | Replaces IP-range trust, which Starlink breaks |

## Policy outline

1. **CA-01 Block legacy authentication.** All users, all cloud apps. Grant: block.
2. **CA-02 Require compliant device.** Cloud apps in scope. Grant: require device marked compliant. Exclude only break-glass accounts, which have separately monitored controls.
3. **CA-03 Phishing-resistant MFA for privileged roles.** Grant: phishing-resistant MFA authentication strength.
4. **CA-04 Phishing-resistant MFA for all users.** Staged rollout. Grant: phishing-resistant MFA authentication strength.
5. **CA-05 Sign-in risk, Medium.** Grant: require phishing-resistant MFA (step-up). Do not block. Starlink hops can raise Medium risk legitimately.
6. **CA-06 Sign-in risk, High.** Grant: block. Route to SOC.
7. **CA-07 User risk, High.** Grant: require risk remediation and select the appropriate authentication strength. Verify passwordless reauthentication and password-based secure change in report-only and pilot testing.
8. **CA-08 Sign-in frequency for unmanaged sessions.** Scope the shorter sign-in frequency to users and resources that explicitly permit unmanaged access. CA-02 still denies unmanaged devices in its own scope.
9. **CA-09 Traveler group exclusion.** Excluded from IP and geographic location blocks only. CA-01 through CA-08 still apply.

## Validation before enforcement

1. Run the hunting queries for 14 days. Use report-only mode for any new Conditional Access policy.
2. Review the `TriageVerdict` distribution. Expect most Starlink hops to be `LIKELY_BENIGN` or `LOW_SUSPICION`.
3. Confirm `HIGH_SUSPICION` rows match real unmanaged devices before enabling blocks.
4. Enable CA-05 through CA-08 in stages, one ring at a time.
5. Run `queries/preflight/` `getschema` checks first. A `MISSING` required column means the detection is blind, not that it is quiet.

## Constraints

- Licensing: Entra ID P2 for risk-based policies and Identity Protection; Intune for compliance; Defender for Endpoint for MDE onboarding status.
- Test both passwordless session revocation with reauthentication and password-based remediation. See [Microsoft risk policies](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies).
- Verify token protection, CAE client and resource support, strict location enforcement if applicable, and Global Secure Access availability. See [Microsoft CAE](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation).
- Test every policy in report-only mode before enforcement.
