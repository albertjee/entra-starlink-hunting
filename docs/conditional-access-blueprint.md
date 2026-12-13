<div align="center">
  <img src="../assets/aegis-logo.png" alt="AEGIS Agent Identity Governance logo" width="220">
</div>

# Conditional Access Blueprint: Posture Over Location

## Why VIP geo or IP exclusions are the wrong fix

Starlink (AS14593) can change the apparent location of a sign-in within minutes. Legitimate gateway changes can contribute to Entra ID Protection detections such as `unlikelyTravel` and `mcasImpossibleTravel`.

A broad exclusion weakens the policy boundary by removing a location control from every sign-in in scope, including sign-ins with compromised credentials. Keep location exceptions narrow. Use device compliance, phishing-resistant authentication, and identity risk to govern access. Retain logging and SOC coverage for accounts covered by the exception.

## Traveler exclusion from IP geo-blocks

Limit traveler exceptions to **IP and geographic location blocks**. Keep device, MFA, risk, and session controls in scope. A traveler must still meet the applicable device compliance requirement, and the SOC must retain the same sign-in, risk, and alert coverage.

Use a small, named group and review membership quarterly.

## Target design

| Layer | Control | Purpose |
|---|---|---|
| Legacy authentication | Block legacy authentication | Reduces exposure to authentication flows that bypass modern controls. |
| Device posture | Require an Intune-compliant device or Microsoft Entra hybrid join where the policy requires it | Enforces the applicable device access requirement. |
| Authentication strength | Require phishing-resistant MFA, such as a FIDO2 security key or Windows Hello for Business | Reduces exposure to AiTM attacks that relay OTPs or push prompts. |
| Medium sign-in risk | Require phishing-resistant MFA | Adds assurance while preserving an access path for legitimate travelers. |
| High sign-in risk | Block access and route the finding to the SOC | Prevents the risky sign-in and gives the SOC a case to review. |
| User risk, High | Require risk remediation with an appropriate authentication strength | Entra revokes passwordless users' sessions and requires reauthentication. Users with passwords complete a secure password change after MFA. |
| Session binding | Token protection where supported, and sign-in frequency for unmanaged or risky sessions | Limits the value of a stolen refresh or session token |
| Session revocation | Continuous Access Evaluation (CAE) on supported clients and resources | Reevaluates access on critical events without waiting for token expiry. Strict location enforcement is a separate CAE setting for supported IP-based policies. |
| Network context | Use Global Secure Access or trusted secure access service edge (SASE) egress where available | Provides an enterprise-controlled network signal when ISP egress changes. |

## Policy outline

1. **CA-01 · Block legacy authentication.** Apply the block to all users and all cloud apps.
2. **CA-02 · Require a compliant device.** Require a device marked compliant for each in-scope app. Exclude emergency access accounts and monitor them through dedicated controls.
3. **CA-03 · Require phishing-resistant MFA for privileged roles.** Apply the phishing-resistant authentication strength to privileged access.
4. **CA-04 · Extend phishing-resistant MFA to all users.** Apply the same authentication strength through a staged rollout.
5. **CA-05 · Step up medium-risk sign-ins.** Require phishing-resistant MFA. Legitimate Starlink activity can raise this risk level.
6. **CA-06 · Block high-risk sign-ins.** Route the finding to the SOC for review.
7. **CA-07 · Remediate high user risk.** Select the appropriate authentication strength. Verify passwordless reauthentication and secure password change during report-only and pilot testing.
8. **CA-08 · Require more frequent sign-in for unmanaged sessions.** Apply this control where the organization explicitly permits unmanaged access. CA-02 continues to enforce compliance in its scope.
9. **CA-09 · Scope traveler exceptions.** Exclude the traveler group from IP and geographic blocks only. CA-01 through CA-08 continue to apply.

## Validation before enforcement

1. Run the `getschema` checks in `queries/preflight/`. Resolve each `MISSING` required field before relying on the affected detection.
2. Run the hunts for 14 days. Keep new Conditional Access policies in report-only mode during the pilot.
3. Verify the `TriageVerdict` distribution against known activity. Review samples across verdicts and confirm the evidence behind `HIGH_SUSPICION` findings. Use the [SOC triage playbook](soc-triage-playbook.md) to decide when to verify activity and when to contain it.
4. Enable CA-05 through CA-08 one deployment ring at a time after reviewing report-only results.

## Constraints

- Licensing: Entra ID P2 for risk-based policies and Identity Protection; Intune for compliance; Defender for Endpoint for MDE onboarding status.
- Test both passwordless session revocation with reauthentication and password-based remediation. See [Microsoft risk policies](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies).
- Verify token protection, CAE client and resource support, strict location enforcement if applicable, and Global Secure Access availability. See [Microsoft CAE](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation).
- Test every policy in report-only mode before enforcement.

Copyright (c) 2026 Albert Jee, AEGIS JEE Advisory LLC.
