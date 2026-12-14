# Hardening implementation plan

This plan implements the [approved spec](hardening-spec.md) in three reviewable changes. Start from the current working tree and preserve the existing changes. Use the existing PowerShell entry points and sample runners.

## 1. Detection regression tests and release gate

**Files** · `tests/Validate-SentinelSample.ps1`, `tests/Validate-XdrSample.ps1`, `README.md`

1. Compare the existing fixtures with the spec. Add missing cases for benign IP changes, missing device data, duplicate records, and correlation-window boundaries. Derive the boundary expectations from each query's current comparison. Give each boundary case a shared reference time relative to query execution so exact offsets stay deterministic and fixtures stay inside the lookback.
2. Extend the existing assertions for row count, verdict, and escalation where available. Use dedicated fixture identities so a duplicate or unexpected result can be traced to a specific case. Keep the production query files as the source for both suites.
3. Run both suites against an approved Log Analytics test workspace. Verify failure reporting with a temporary query change in an isolated copy, then rerun against the unchanged candidate. Document the release gate in the README and record the tested commit SHA and both suite totals with each release candidate.

## 2. Azure setup recovery

**Files** · `Setup-EntraLogAnalytics.ps1`, `tests/Test-EntraSetupSafety.ps1`, `README.md`

1. Add the `Microsoft.Insights` registration check on the Apply path after confirming a change is needed and before the first write. Keep Preview and WhatIf usable and preserve confirmation for both writes.
2. Use the same destination and category checks for an existing setting and for readback after a successful write. Bound retries for a temporarily missing or incomplete readback. Stop on a confirmed destination conflict.
3. Report whether the workspace was created or reused, whether the setting write was attempted, and whether the setting was verified. On retry, discover the existing resources and accept a matching setting without another write.
4. Extend the Azure mocks to cover registration failure, write failure after workspace creation, delayed readback, permanent mismatch, and recovery on retry. Check write counts and the error messages users rely on to recover. Run the setup safety script and the pack validator locally.

## 3. Defender XDR alert classification

**Files** · `queries/defender-xdr/starlink-alert-correlation.kql`, `tests/Validate-XdrSample.ps1`, `docs/soc-triage-playbook.md`. Update `queries/preflight/verify-xdr-schema.kql` if the implementation reads a new optional field.

1. Review available alert metadata before adding any production mappings. Record the field and observed values that distinguish travel from replay. If evidence is unavailable, proceed with classification-source reporting and fallback coverage and leave production mappings inactive.
2. Add the classification source to the hunt output and analyst evidence. Keep the existing output columns and correlation logic. Route missing or unmapped metadata through the current title matching, and preserve the replay signal when it conflicts with travel evidence.
3. Add fixtures for renamed alerts, missing and unmapped metadata, unrelated alerts, and conflicting signals. Use fixture-only mappings to exercise the structured path. Re-run existing wrong-device, stale-alert, and escalation cases. Update the triage playbook to explain how to interpret the source.

## Completion checks

- The pack validator and mocked setup safety tests pass, and GitHub's normal PR checks still run without Azure credentials.
- Before publishing, both synthetic suites pass against the same final candidate SHA in the approved Log Analytics test workspace. If access is unavailable, keep the release gate open and report the missing run.
- Record whether any production alert mapping was activated and the evidence for it. Keep native Defender XDR validation deferred as specified.
