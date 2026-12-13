# Project Handoff: entra-starlink-hunting

## Status at a glance

- **Local path:** `C:\Dev\entra-starlink-hunting`
- **Remote:** https://github.com/albertjee/entra-starlink-hunting (PUBLIC, branch `main`)
- **Git state:** local commits not yet pushed. Origin is at `1d05bd4`.
- **Validator:** `pwsh -NoProfile -File ./tests/Validate-KqlPack.ps1` exits 0, 37 passed, 0 failed. These are static checks only.
- **Live Sentinel validation (2026-12-13):** In one test Log Analytics workspace, all 24 schema checks passed. Both Sentinel hunts and the persistence audit ran successfully in count-only mode and returned zero matches.
- **Defender XDR:** Live validation is pending.

## Commit history

| Commit | Content | Pushed |
|---|---|---|
| `9ce24ca` | Initial commit: KQL pack, docs, validator, LICENSE | Yes |
| `1d05bd4` | GitHub Actions validator workflow, live badge | Yes |
| `6204016` | Preflight schema checks, alert correlation, shared verdict logic, honest validation scope | No |
| `825a0e5` | Add `docs/HANDOFF.md` | No |

Commit author is `Albert Jee <61815403+albertjee@users.noreply.github.com>`.

## Repository layout

```text
queries/preflight/              verify-sentinel-schema.kql, verify-xdr-schema.kql   (getschema, live)
queries/sentinel/               starlink-hop-vs-replay.kql, same-session-ip-hop-sentinel.kql
queries/defender-xdr/           starlink-device-posture-hunt.kql, starlink-alert-correlation.kql,
                                same-session-ip-hop-xdr.kql
queries/remediation/            post-hop-persistence-audit.kql
docs/                           conditional-access-blueprint.md, soc-triage-playbook.md, HANDOFF.md
Setup-EntraLogAnalytics.ps1     workspace setup, Sentinel preflight, count-only validation
tests/Validate-KqlPack.ps1      static checks
.github/workflows/validate.yml  CI runs the validator on push and PR
```

## Design decisions

- **Posture over location.** Starlink ASN 14593 is the anchor. Verdicts depend on device posture, not geography.
- **Four verdicts:** `HIGH_SUSPICION`, `LOW_SUSPICION`, `LIKELY_BENIGN`, `INVESTIGATE`. Rules are deterministic.
- **Escalation:** `Escalate = true` only for `HIGH_SUSPICION` with at least one alert or correlated risk event.
- **Velocity is evidence only.** LEO gateway hops can look physically impossible, so velocity never escalates alone.
- **Schema separation:** Sentinel uses string ASN and `DeviceDetail`. XDR uses integer ASN and `AccountUpn` and `EntraDeviceId`. The validator enforces this for `sentinel/` and `defender-xdr/`. `preflight/` is excluded on purpose.
- **Blueprint policy:** travelers are excluded from IP and geo blocks only. Posture, MFA, and risk controls still apply.

## Open items (priority order)

1. **Push the local commits** to `origin/main`. Awaiting explicit approval.
2. **Validate Defender XDR in a tenant with Advanced Hunting.** Run the two preflight blocks separately, then run the three Defender XDR hunts.
3. **Test a known matching Sentinel scenario** and record the expected verdict and escalation flag. Repeat the schema preflight in each target workspace.
4. **Confirm XDR field names:** `Latitude`, `Longitude`, `UserAgent`, and `SessionId` in `AADSignInEventsBeta`, and `IncidentId` in `AlertInfo`.
5. **EntraIdSignInEvents migration.** Only `AADSignInEventsBeta` is covered. If your tenant has both tables, add the same preflight for `EntraIdSignInEvents`.
6. **CRLF warnings** from git. The content is fine. A `.gitattributes` file would silence them.
7. **Known limit:** the Sentinel `CorrelationId` pairing tier has low yield, because `CorrelationId` is usually unique per sign-in.

## Known gaps and limits

- The Sentinel test workspace exposes `DeviceDetail` and `LocationDetails` as `dynamic` on interactive sign-ins and `string` on non-interactive sign-ins. The queries parse these fields before combining the tables.
- The live runs confirmed that the Sentinel queries execute in the test workspace. Positive matches, verdicts, and thresholds still need validation.
- The CI badge proves only that static checks pass. It does not prove KQL works.
- The persistence audit covers only the four named `AuditLogs` operations. The XDR `CloudAppEvents` variant is a comment, unverified.
- Alert correlation matches on title keywords. Title strings are not guaranteed stable across Defender releases.
- The `Latitude`/`Longitude` probe in XDR block 2 reports coverage. Zero coverage means velocity is `None` by design.

## How to resume

1. `cd C:\Dev\entra-starlink-hunting`
2. Run `pwsh -NoProfile -File ./tests/Validate-KqlPack.ps1` to confirm the baseline.
3. In a target workspace, run `Setup-EntraLogAnalytics.ps1` with `-Mode Preflight`, then `-Mode ValidateQueries`. For Defender XDR, use Advanced Hunting.
4. Decide whether to push. Then run `git push origin main`.
5. Tune thresholds against real sign-in volume. Start with `lookback`, `hopWindow`, and `correlationWindow`.

## Ownership

- **Repo owner and publisher:** Albert Jee (AEGIS JEE Advisory LLC)
- **Push decisions:** Albert Jee. Pushes to `origin` need explicit approval.
