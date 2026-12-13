# Project Handoff: entra-starlink-hunting

Updated December 13, 2026.

## Status at a glance

- **Local path:** `C:\Dev\entra-starlink-hunting`
- **Remote:** https://github.com/albertjee/entra-starlink-hunting (PUBLIC, branch `main`)
- **Git state:** `main` is at `21e259a`, three commits ahead of the local `origin/main` reference at `1d05bd4`. The sample test and handoff updates are uncommitted.
- **Local CI checks:** Run `pwsh -NoProfile -File ./tests/Validate-KqlPack.ps1` for the pack checks and `pwsh -NoProfile -File ./tests/Test-EntraSetupSafety.ps1` for mocked setup write checks.
- **Live Sentinel validation (2026-12-13, after review fixes):** All 38 schema checks passed in one Log Analytics test workspace. Both Sentinel hunts and the persistence audit executed and returned zero matches.
- **Synthetic Sentinel validation:** All 32 checks passed in Log Analytics, including missing prior OS, unlinked risk, and interleaved sign-ins.
- **Defender XDR synthetic validation:** All 44 checks passed in Log Analytics via `ValidateXdrSamples`, including direct wrong-device and stale alert checks for the alert-correlation hunt. Live Defender schema, telemetry coverage, and custom detection eligibility remain pending.

## Resume with Defender XDR

1. In the test tenant's [Microsoft 365 admin center](https://admin.microsoft.com), open **Billing → Purchase services** and look for the one-month **Microsoft 365 E5** trial. Review checkout and recurring billing terms before accepting. If E5 is unavailable, check for separate Defender for Endpoint Plan 2 and Entra ID P2 trials in the same test tenant. [XDR lab setup](https://learn.microsoft.com/en-us/defender-xdr/setup-m365deval) · [E5 trial terms](https://www.microsoft.com/en-us/microsoft-365/enterprise/e5)
2. Assign the trial license to the test account and open **Hunting → Advanced hunting** in the [Defender portal](https://security.microsoft.com). Onboard a disposable Windows VM if endpoint telemetry is needed for `DeviceInfo`. [Endpoint onboarding guide](https://learn.microsoft.com/en-us/defender-endpoint/defender-endpoint-trial-user-guide)
3. Run both XDR preflight blocks separately against `EntraIdSignInEvents`. Sign-in data requires Entra ID P2. Confirm `DeviceInfo`, `AlertInfo`, and `AlertEvidence`. Optional missing `IncidentId` leaves the alert's ID available for investigation.
4. Verify network classification using known Starlink traffic. Where native ASN is absent, configure the current AS14593 prefixes in each query and block 2. Run all three XDR hunts and record query errors or counts separately from schema results. Share counts and status rows without raw sign-in or alert records.

## Commit history

| Commit | Content |
|---|---|
| `9ce24ca` | Initial commit: KQL pack, docs, validator, LICENSE |
| `1d05bd4` | GitHub Actions validator workflow, live badge |
| `6204016` | Preflight schema checks, alert correlation, shared verdict logic, honest validation scope |
| `825a0e5` | Add `docs/HANDOFF.md` |
| `21e259a` | Validate Sentinel hunts against live Entra log schemas |

Commit author is `Albert Jee <61815403+albertjee@users.noreply.github.com>`.

## Repository layout

```text
queries/preflight/              verify-sentinel-schema.kql, verify-xdr-schema.kql   (getschema, live)
queries/sentinel/               starlink-hop-vs-replay.kql, same-session-ip-hop-sentinel.kql
queries/defender-xdr/           starlink-device-posture-hunt.kql, starlink-alert-correlation.kql,
                                same-session-ip-hop-xdr.kql
queries/remediation/            post-hop-persistence-audit.kql
docs/                           conditional-access-blueprint.md, soc-triage-playbook.md, HANDOFF.md
Setup-EntraLogAnalytics.ps1     workspace setup, schema checks, live counts, synthetic validation
tests/Validate-KqlPack.ps1      static checks
tests/Validate-SentinelSample.ps1  15 synthetic cases per Sentinel hunt and two audit checks
tests/Validate-XdrSample.ps1     44 synthetic checks across the three Defender XDR hunts
.github/workflows/validate.yml  CI runs the validator on push and PR
```

## Design decisions

- **Posture over location.** Starlink ASN 14593 is the anchor. Verdicts depend on device posture, not geography.
- **Four verdicts:** `HIGH_SUSPICION`, `LOW_SUSPICION`, `LIKELY_BENIGN`, `INVESTIGATE`. Rules are deterministic.
- **Escalation:** `Escalate = true` requires `HIGH_SUSPICION` with either an exact Sentinel risk correlation or timely Defender XDR impacted-device evidence for the account.
- **Velocity is evidence only.** LEO gateway hops can look physically impossible, so velocity never escalates alone.
- **Schema separation:** Sentinel uses string ASN and `DeviceDetail`. XDR uses integer ASN and `AccountUpn` and `EntraIdDeviceId`. The validator enforces this for `sentinel/` and `defender-xdr/`. `preflight/` is excluded on purpose.
- **Blueprint policy:** travelers are excluded from IP and geo blocks only. Posture, MFA, and risk controls still apply.

## Open items (priority order)

1. **Validate Defender XDR.** Follow the trial and preflight steps above. Confirm native or prefix-based Starlink coverage, numeric posture values, and the custom detection event identifiers.
2. **Commit the validated changes intended for the pack.** Public push remains a separate decision and requires Albert's explicit approval.
3. **Repeat the schema preflight in each target workspace.** Validate detection behavior with representative sign-in data before enabling alerts. Start tuning with `lookback`, `hopWindow`, and `correlationWindow`.

## Known gaps and limits

- The Sentinel test workspace exposes `DeviceDetail` and `LocationDetails` as `dynamic` on interactive sign-ins and `string` on non-interactive sign-ins. The queries parse these fields before combining the tables.
- The current Sentinel queries passed schema, execution, and synthetic checks. The live workspace returned zero matches, so real-world detection behavior still needs representative activity before scheduled alerts are enabled.
- The CI badge proves only that static checks pass. It does not prove KQL works.
- The persistence audit covers only the four named `AuditLogs` operations. The XDR `CloudAppEvents` variant is a comment, unverified.
- Alert correlation matches on title keywords. Title strings are not guaranteed stable across Defender releases.
- The `Latitude`/`Longitude` probe in XDR block 2 reports coverage. Zero coverage means velocity is `None` by design.
- The Sentinel `CorrelationId` pairing tier can have low yield when correlation IDs differ across sign-ins.

## Reproduce the Sentinel checks

Run the static validator from the repo root. In the signed-in PowerShell session, run `& .\tests\Invoke-SentinelValidation.ps1 -ResourceGroupName '<resource-group>' -WorkspaceName '<workspace>'`. It runs the three read-only modes below in order against the existing workspace.

Keep launchers that pin Albert's tenant, subscription, or workspace in the Git-ignored `tests/local/` directory. The shared runner accepts these values at runtime.

| Mode | Expected result in this test |
| --- | --- |
| `Preflight` | All required fields `OK`, including sign-in outcomes and AuditLogs fields |
| `ValidateQueries` | Two hunts and one persistence audit executed. The original run returned zero matches. |
| `ValidateSamples` | 32 `PASS` rows across two Sentinel hunts and two persistence audit checks |

For a fresh setup, `Apply` configures tenant-wide interactive, non-interactive, audit, and user risk log export. The first setup hit HTTP 409 until Albert registered `Microsoft.Insights` on the Azure subscription. Once it showed `Registered`, rerunning `Apply` succeeded. Azure context is established in Albert's PowerShell session.

## Ownership

- **Repo owner and publisher:** Albert Jee (AEGIS JEE Advisory LLC)
- **Push decisions:** Albert Jee. Pushes to `origin` need explicit approval.
